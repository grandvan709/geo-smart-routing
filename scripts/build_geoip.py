"""Сборка geoip.dat: config/geoip.yaml + data/geoip-custom/*.txt + data/ai-overrides.json."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import sources
from common import ROOT, load_yaml, url_cache_name
from conflicts import ownership_order, resolve_geoip
from datio import collapse_networks, parse_cidr_text

OVERRIDES_PATH = ROOT / "data" / "ai-overrides.json"

#: отчёт об устранённых пересечениях (заполняет build(), читает build_all)
LAST_CONFLICTS: list[dict] = []


def _is_geoip_change(change: dict) -> bool:
    """move-правки хранят from/to (без list) — их тоже надо брать."""
    if change.get("op") == "move":
        return (str(change.get("from", "")).startswith("geoip/")
                or str(change.get("to", "")).startswith("geoip/"))
    return str(change.get("list", "")).startswith("geoip/")


def load_overrides() -> list[dict]:
    if not OVERRIDES_PATH.exists():
        return []
    payload = json.loads(OVERRIDES_PATH.read_text(encoding="utf-8"))
    return [c for c in payload.get("changes", []) if _is_geoip_change(c)]


def _cidr_arg(value: str):
    value = value.strip()
    if value.startswith("cidr:"):
        value = value.split(":", 1)[1]
    return ipaddress.ip_network(value, strict=False)


def _source_nets(spec: dict, loyalsoldier_cache: dict) -> tuple[list, int, str]:
    """Возвращает (сети, сколько строк пропущено, человекочитаемое описание источника)."""
    if "asn" in spec:
        asns = spec["asn"] if isinstance(spec["asn"], list) else [spec["asn"]]
        nets, skipped = [], 0
        for asn in asns:
            prefixes = sources.ripe_asn_prefixes(int(asn))
            parsed, bad = parse_cidr_text("\n".join(prefixes), source=f"AS{asn}")
            nets.extend(parsed)
            skipped += bad
        return nets, skipped, "asn:" + ",".join(f"AS{int(a)}" for a in asns)

    if "sdr" in spec:
        appid = int(spec["sdr"])
        ips = sources.steam_sdr_ips(appid)
        nets = [ipaddress.ip_network(f"{ip}/32") if "." in ip else ipaddress.ip_network(f"{ip}/128") for ip in ips]
        return nets, 0, f"sdr:{appid}"

    if "url" in spec:
        url = spec["url"]
        text = sources.http_get_text(url, cache_name=url_cache_name(url))
        nets, skipped = parse_cidr_text(text, source=url)
        return nets, skipped, f"url:{url}"

    if "file" in spec:
        path = ROOT / spec["file"]
        text = path.read_text(encoding="utf-8")
        nets, skipped = parse_cidr_text(text, source=spec["file"])
        return nets, skipped, f"file:{spec['file']}"

    if "loyalsoldier_geoip" in spec:
        name = str(spec["loyalsoldier_geoip"]).lower()
        if not loyalsoldier_cache:
            loyalsoldier_cache.update(sources.loyalsoldier_geoip())
        nets = loyalsoldier_cache.get(name)
        if nets is None:
            raise KeyError(f"категория {name} не найдена в Loyalsoldier geoip.dat")
        return list(nets), 0, f"loyalsoldier:{name}"

    raise ValueError(f"неизвестный тип источника geoip: {spec}")


def build() -> tuple[dict[str, list], dict]:
    config = load_yaml("config/geoip.yaml")
    categories_cfg = config.get("categories") or {}
    loyalsoldier_cache: dict = {}

    result: dict[str, list] = {}
    stats: dict[str, dict] = {}

    for name, cat_cfg in categories_cfg.items():
        raw: list = []
        skipped = 0
        used_sources: list[str] = []
        for spec in (cat_cfg or {}).get("sources") or []:
            nets, bad, desc = _source_nets(spec, loyalsoldier_cache)
            raw.extend(nets)
            skipped += bad
            used_sources.append(desc)

        collapsed = collapse_networks(raw)
        result[name] = collapsed
        stats[name] = {
            "sources": used_sources,
            "raw": len(raw),
            "entries": len(collapsed),
            "v4": sum(1 for n in collapsed if n.version == 4),
            "v6": sum(1 for n in collapsed if n.version == 6),
            "skipped": skipped,
        }

    # --- ai-overrides (после всех источников) ---
    for change in load_overrides():
        op = change.get("op")
        if op == "add":
            name = change["list"].split("/", 1)[1]
            result.setdefault(name, []).append(_cidr_arg(change["value"]))
        elif op == "remove":
            name = change["list"].split("/", 1)[1]
            net = _cidr_arg(change["value"])
            result[name] = [n for n in result.get(name, []) if n != net]
        elif op == "move":
            src = change["from"].split("/", 1)[1]
            dst = change["to"].split("/", 1)[1]
            net = _cidr_arg(change["value"])
            result[src] = [n for n in result.get(src, []) if n != net]
            result.setdefault(dst, []).append(net)
        else:
            raise ValueError(f"неизвестный op в ai-overrides: {op}")

    for name in result:
        result[name] = collapse_networks(result[name])

    # --- разрешение пересечений: сети у одного владельца ---
    policy = load_yaml("config/policy.yaml")
    before = {name: len(nets) for name, nets in result.items()}
    result, conflict_report = resolve_geoip(result, ownership_order(policy, "geoip"))
    for name in result:
        result[name] = collapse_networks(result[name])
        if name in stats:
            stats[name]["entries"] = len(result[name])
            stats[name]["v4"] = sum(1 for n in result[name] if n.version == 4)
            stats[name]["v6"] = sum(1 for n in result[name] if n.version == 6)
            stats[name]["deduped"] = before.get(name, 0) - len(result[name])
    LAST_CONFLICTS[:] = conflict_report
    return result, stats


def write_text_lists(result: dict[str, list], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, nets in result.items():
        lines = [f"# geoip:{name} — {len(nets)} записей (сгенерировано scripts/build_geoip.py)"]
        lines += [str(n) for n in nets]
        (out_dir / f"{name}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    cats, st = build()
    for name, s in st.items():
        print(f"geoip:{name:14s} entries={s['entries']:6d} (v4={s['v4']}, v6={s['v6']}) raw={s['raw']} skipped={s['skipped']}")
