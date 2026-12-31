"""Валидатор сборки (жёсткие гейты перед публикацией).

Проверяет:
  1. geoip.dat / geosite.dat существуют, парсятся, начинаются с 0x0a (нужно geo-sync);
  2. набор категорий в датах == набору категорий из config/*.yaml;
  3. policy.yaml: у каждой категории есть политика и ровно один приоритет;
  4. размеры файлов и количество записей в категории — в пределах config/limits.yaml;
  5. конфликты: не бывает, что direct-категория (более приоритетная) перекрывает proxy/block;
  6. MANIFEST.json согласован с датами (sha256, размеры, количество записей).

Запуск: python scripts/validate.py   (exit 1 — есть ошибки)
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict

from common import RELEASE_DIR, load_yaml, policy_map
from datio import decode_geoip_networks, decode_geosite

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


def resolve_conflict(winner_policy: str, loser_policy: str) -> bool:
    """True — допустимо (winner приоритетнее), False — ошибка."""
    if winner_policy == loser_policy:
        return True
    return winner_policy != "direct"



def check_geosite_conflicts(geosite: dict, prio: dict, pol: dict) -> None:
    index: dict[tuple[int, str], list[str]] = defaultdict(list)
    for name, rules in geosite.items():
        for r in rules:
            index[(r.type, r.value)].append(name)

    bad = 0
    pair_overlaps: dict[tuple[str, str], int] = defaultdict(int)
    for (_, value), names in index.items():
        if len(names) < 2:
            continue
        ordered = sorted(set(names), key=lambda n: (prio.get(n, 999), n))
        winner = ordered[0]
        for other in ordered[1:]:
            if not resolve_conflict(pol[winner], pol[other]):
                bad += 1
                if bad <= 10:
                    err(
                        f"geosite-конфликт: {value} есть в {winner} ({pol[winner]}, prio {prio[winner]}) "
                        f"и в {other} ({pol[other]}, prio {prio[other]}): direct перекроет {pol[other]}"
                    )
            pair_overlaps[tuple(sorted((winner, other)))] += 1
    if bad:
        err(f"geosite: всего конфликтов приоритета: {bad}")
    for pair, count in sorted(pair_overlaps.items(), key=lambda kv: -kv[1])[:15]:
        print(f"  geosite overlap: {pair[0]} ∩ {pair[1]} = {count}")


def _sweep_overlaps(cats: dict, version: int) -> set[tuple[str, str]]:
    events: list[tuple[int, int, str]] = []
    for name, nets in cats.items():
        for net in nets:
            if net.version != version:
                continue
            events.append((int(net.network_address), 1, name))
            events.append((int(net.broadcast_address) + 1, 0, name))
    events.sort(key=lambda e: (e[0], e[1]))
    active: dict[str, int] = {}
    pairs: set[tuple[str, str]] = set()
    for _, kind, name in events:
        if kind == 1:
            for other in active:
                if other != name:
                    pairs.add((name, other) if name < other else (other, name))
            active[name] = active.get(name, 0) + 1
        else:
            active[name] -= 1
            if active[name] == 0:
                del active[name]
    return pairs


def check_geoip_conflicts(geoip: dict, prio: dict, pol: dict) -> None:
    pairs = _sweep_overlaps(geoip, 4) | _sweep_overlaps(geoip, 6)
    for a, b in sorted(pairs):
        winner, loser = sorted((a, b), key=lambda n: (prio.get(n, 999), n))
        if not resolve_conflict(pol[winner], pol[loser]):
            err(
                f"geoip-конфликт: {winner} ({pol[winner]}, prio {prio[winner]}) перекрывается с "
                f"{loser} ({pol[loser]}, prio {prio[loser]}) — direct-правило сработает раньше"
            )
        else:
            print(f"  geoip overlap: {winner}({pol[winner]}) ∩ {loser}({pol[loser]}) — решается приоритетом")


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

    print("--- конфликты geosite ---")
    check_geosite_conflicts(geosite, prio, pol)
    print("--- конфликты geoip ---")
    check_geoip_conflicts(geoip, prio, pol)

    check_manifest(geoip, geosite, gb, sb)

    print("--- итог ---")
    print(f"geoip.dat {len(gb)} bytes, {len(geoip)} категорий; geosite.dat {len(sb)} bytes, {len(geosite)} категорий")
    return report()


if __name__ == "__main__":
    sys.exit(main())
