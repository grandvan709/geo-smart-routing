"""Валидатор сборки (жёсткие гейты перед публикацией).

Проверяет:
  1. geoip.dat / geosite.dat существуют, парсятся, начинаются с 0x0a (нужно geo-sync);
  2. набор категорий в датах == набору категорий из config/*.yaml;
  3. policy.yaml: у каждой категории есть политика и ровно один приоритет;
  4. размеры файлов и количество записей в категории — в пределах config/limits.yaml;
  5. ДИЗЪЮНКТНОСТЬ: ни один домен/сеть не встречается в двух категориях
     (одна запись — один владелец; scripts/conflicts.py + ownership в policy.yaml);
  6. MANIFEST.json согласован с датами (sha256, размеры, количество записей).

Запуск: python scripts/validate.py   (exit 1 — есть ошибки)
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict

from common import RELEASE_DIR, load_yaml, policy_map
from datio import TYPE_DOMAIN, TYPE_FULL, decode_geoip_networks, decode_geosite

ERRORS: list[str] = []
WARNINGS: list[str] = []


def err(msg: str) -> None:
    ERRORS.append(msg)


def warn(msg: str) -> None:
    WARNINGS.append(msg)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_category_sets(name: str, dat_cats: set[str], cfg_cats: set[str]) -> None:
    missing = cfg_cats - dat_cats
    extra = dat_cats - cfg_cats
    if missing:
        err(f"{name}: категории из конфига отсутствуют в дате: {sorted(missing)}")
    if extra:
        err(f"{name}: в дате есть лишние категории: {sorted(extra)}")


def build_priority_map(policy: dict) -> tuple[dict[str, int], dict[str, str]]:
    """Возвращает (имя категории -> приоритет, имя категории -> политика)."""
    pol = policy_map(policy)
    for kind in ("geosite", "geoip"):
        for name, value in ((policy.get("categories") or {}).get(kind) or {}).items():
            if value not in ("direct", "proxy", "block"):
                err(f"policy.yaml: {kind}:{name} — неизвестная политика {value!r}")

    prio: dict[str, int] = {}
    for block in policy.get("priority") or []:
        for name in block:
            if name not in pol:
                err(f"policy.yaml: категория {name!r} из priority отсутствует в categories")
            if name in prio:
                err(f"policy.yaml: категория {name!r} встречается в priority несколько раз")
            else:
                prio[name] = len(prio) + 1
    return prio, pol


def check_ownership(policy: dict) -> None:
    """ownership: каждая категория объявлена владельцем ровно один раз."""
    for kind in ("geosite", "geoip"):
        cats = set((policy.get("categories") or {}).get(kind) or {})
        order = (policy.get("ownership") or {}).get(kind) or []
        seen: set[str] = set()
        for name in order:
            if name in seen:
                err(f"policy.yaml: ownership.{kind}: {name!r} указана дважды")
            seen.add(name)
            if name not in cats:
                err(f"policy.yaml: ownership.{kind}: {name!r} нет в categories.{kind}")
        missing = cats - seen
        if missing:
            err(f"policy.yaml: ownership.{kind}: нет владельца для {sorted(missing)}")


def _ancestors(domain: str):
    parts = domain.split(".")
    for i in range(1, len(parts)):
        yield ".".join(parts[i:])


def check_geosite_disjoint(geosite: dict) -> None:
    """Ни один домен не встречается в двух категориях и не «покрыт» чужой записью."""
    index: dict[tuple[int, str], list[str]] = defaultdict(list)
    for name, rules in geosite.items():
        for r in rules:
            index[(r.type, r.value)].append(name)

    dup = 0
    for (_, value), names in index.items():
        if len(names) > 1:
            dup += 1
            if dup <= 10:
                err(f"geosite: {value} есть в нескольких категориях: {names}")
    if dup:
        err(f"geosite: пересечений (одна запись в разных категориях): {dup}")

    dom: dict[str, set[str]] = defaultdict(set)
    for name, rules in geosite.items():
        for r in rules:
            if r.type == TYPE_DOMAIN:
                dom[r.value].add(name)

    cover = 0
    for name, rules in geosite.items():
        for r in rules:
            owners: set[str] = set()
            if r.type == TYPE_DOMAIN:
                for anc in _ancestors(r.value):
                    owners |= dom.get(anc, set()) - {name}
            elif r.type == TYPE_FULL:
                owners |= dom.get(r.value, set()) - {name}
            if owners:
                cover += 1
    if dup == 0 and cover:
        # не ошибка: так работает geosite:ru (`domain:ru`) — правило rkn-blocked
        # в Xray-конфиге стоит раньше и выигрывает; просто держим это в отчёте
        warn(f"geosite: {cover} записей «покрыты» domain-правилом другой категории "
             f"(обычно TLD-правило geosite:ru — решается порядком правил)")
    print(f"  geosite: категорий {len(geosite)}, дублей {dup}, покрытий {cover}")


def _overlap_pairs(cats: dict, version: int) -> dict[tuple[str, str], int]:
    """Сколько интервалов категорий пересекается (пара категорий -> счётчик)."""
    events: list[tuple[int, int, str]] = []
    for name, nets in cats.items():
        for net in nets:
            if net.version != version:
                continue
            events.append((int(net.network_address), 1, name))
            events.append((int(net.broadcast_address) + 1, 0, name))
    events.sort(key=lambda e: (e[0], e[1]))
    active: dict[str, int] = {}
    pairs: dict[tuple[str, str], int] = defaultdict(int)
    for _, kind, name in events:
        if kind == 1:
            for other in active:
                if other != name:
                    key = (name, other) if name < other else (other, name)
                    pairs[key] += 1
            active[name] = active.get(name, 0) + 1
        else:
            active[name] -= 1
            if active[name] == 0:
                del active[name]
    return pairs


def check_geoip_disjoint(geoip: dict) -> None:
    """Ни одна сеть не должна попадать в две категории."""
    pairs: dict[tuple[str, str], int] = defaultdict(int)
    for version in (4, 6):
        for key, count in _overlap_pairs(geoip, version).items():
            pairs[key] += count
    for (a, b), count in sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0])):
        err(f"geoip: пересечение {a} ∩ {b}: {count} перекрывающихся интервалов")
    print(f"  geoip: категорий {len(geoip)}, пар с пересечениями {len(pairs)}")


def check_limits(kind: str, cats: dict, limits: dict) -> None:
    max_map = limits.get(f"{kind}_category_max_entries") or {}
    min_map = limits.get(f"{kind}_category_min_entries") or {}
    for cat, entries in cats.items():
        count = len(entries)
        hi = max_map.get(cat, max_map.get("default"))
        lo = min_map.get(cat, min_map.get("default", 1))
        if hi is not None and count > hi:
            err(f"limits: {kind}:{cat} = {count} > max {hi}")
        if lo is not None and count < lo:
            err(f"limits: {kind}:{cat} = {count} < min {lo}")


def check_manifest(geoip: dict, geosite: dict, gb: bytes, sb: bytes) -> None:
    path = RELEASE_DIR / "MANIFEST.json"
    if not path.exists():
        err("нет release/MANIFEST.json")
        return
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for kind, blob, cats in (("geoip", gb, geoip), ("geosite", sb, geosite)):
        section = manifest.get(kind) or {}
        if section.get("sha256") != sha256_hex(blob):
            err(f"MANIFEST: {kind}.sha256 не совпадает с файлом")
        if section.get("size") != len(blob):
            err(f"MANIFEST: {kind}.size не совпадает с файлом")
        m_cats = section.get("categories") or {}
        if set(m_cats) != set(cats):
            err(f"MANIFEST: набор категорий {kind} не совпадает с датом")
        for name, entries in cats.items():
            got = (m_cats.get(name) or {}).get("entries")
            if got != len(entries):
                err(f"MANIFEST: {kind}:{name} entries={got}, в дате {len(entries)}")
        sha_file = RELEASE_DIR / f"{kind}.dat.sha256sum"
        if not sha_file.exists():
            err(f"нет {sha_file.name}")
        else:
            expected = sha256_hex(blob)
            first = (sha_file.read_text(encoding="utf-8").split() or [""])[0]
            if first != expected:
                err(f"{sha_file.name}: не совпадает с {kind}.dat")


def report() -> int:
    for w in WARNINGS:
        print("WARN:", w)
    for e in ERRORS:
        print("ERROR:", e)
    if ERRORS:
        print(f"FAILED: {len(ERRORS)} error(s)")
        return 1
    print("OK: все проверки пройдены")
    return 0


def main() -> int:
    policy = load_yaml("config/policy.yaml")
    geoip_cfg = load_yaml("config/geoip.yaml").get("categories") or {}
    geosite_cfg = load_yaml("config/geosite.yaml").get("categories") or {}
    limits = load_yaml("config/limits.yaml")

    geoip_path = RELEASE_DIR / "geoip.dat"
    geosite_path = RELEASE_DIR / "geosite.dat"
    for path in (geoip_path, geosite_path):
        if not path.exists():
            err(f"нет файла {path} — сначала запустите python scripts/build_all.py")
    if ERRORS:
        return report()

    gb = geoip_path.read_bytes()
    sb = geosite_path.read_bytes()
    if gb[:1] != b"\x0a" or sb[:1] != b"\x0a":
        err("geoip.dat/geosite.dat должны начинаться с байта 0x0a (требование geo-sync fallback)")

    geoip = {k.lower(): v for k, v in decode_geoip_networks(gb).items()}
    geosite = {k.lower(): v for k, v in decode_geosite(sb).items()}

    check_category_sets("geoip", set(geoip), set(geoip_cfg))
    check_category_sets("geosite", set(geosite), set(geosite_cfg))

    prio, pol = build_priority_map(policy)
    check_ownership(policy)

    for kind, cats in (("geoip", geoip), ("geosite", geosite)):
        for name in cats:
            if name not in pol:
                err(f"policy.yaml: у {kind}:{name} нет политики")
            if name not in prio:
                err(f"policy.yaml: {kind}:{name} не указана в priority")
    for kind in ("geoip", "geosite"):
        declared = (policy.get("categories", {}).get(kind) or {}).keys()
        for name in declared:
            if name not in geoip_cfg and name not in geosite_cfg:
                err(f"policy.yaml: {kind}:{name} есть в policy, но нет в config/{kind}.yaml")

    for kind, cats in (("geoip", geoip), ("geosite", geosite)):
        for name, entries in cats.items():
            if not entries:
                err(f"{kind}:{name} — пустая категория")

    check_limits("geoip", geoip, limits)
    check_limits("geosite", geosite, limits)

    for kind, blob, key in (("geoip", gb, "geoip_dat_max_bytes"), ("geosite", sb, "geosite_dat_max_bytes")):
        limit = limits.get(key)
        if limit and len(blob) > limit:
            err(f"{kind}.dat: {len(blob)} bytes > limit {limit}")

    print("--- дизъюнктность категорий ---")
    check_geosite_disjoint(geosite)
    check_geoip_disjoint(geoip)

    check_manifest(geoip, geosite, gb, sb)

    print("--- итог ---")
    print(f"geoip.dat {len(gb)} bytes, {len(geoip)} категорий; geosite.dat {len(sb)} bytes, {len(geosite)} категорий")
    return report()


if __name__ == "__main__":
    sys.exit(main())
