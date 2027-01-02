"""Сборка geosite.dat: config/geosite.yaml + data/geosite-custom/*.txt + data/ai-overrides.json."""

from __future__ import annotations

import json
from pathlib import Path

import sources
from common import ROOT, load_yaml, url_cache_name
from conflicts import ownership_order, resolve_geosite
from datio import (
    TYPE_DOMAIN,
    TYPE_FULL,
    Rule,
    is_valid_domain,
    merge_rules,
    normalize_domain,
    parse_dlc_text,
    rule_from_value,
    rule_to_value,
)

OVERRIDES_PATH = ROOT / "data" / "ai-overrides.json"

#: отчёт об устранённых пересечениях (заполняет build(), читает build_all)
LAST_CONFLICTS: list[dict] = []


def _is_geosite_change(change: dict) -> bool:
    """move-правки хранят from/to (без list) — их тоже надо брать."""
    if change.get("op") == "move":
        return (str(change.get("from", "")).startswith("geosite/")
                or str(change.get("to", "")).startswith("geosite/"))
    return str(change.get("list", "")).startswith("geosite/")


def load_overrides() -> list[dict]:
    if not OVERRIDES_PATH.exists():
        return []
    payload = json.loads(OVERRIDES_PATH.read_text(encoding="utf-8"))
    return [c for c in payload.get("changes", []) if _is_geosite_change(c)]


def parse_domain_list(text: str) -> tuple[list[Rule], int]:
    """Список доменов (по одному в строке). Строки с мусором пропускаются."""
    rules: list[Rule] = []
    skipped = 0
    for raw in text.splitlines():
        line = raw.strip().strip('"').strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        line = line.split("#", 1)[0].strip()
        if not line or " " in line or "/" in line:
            skipped += 1
            continue
        domain = normalize_domain(line)
        if not is_valid_domain(domain):
            skipped += 1
            continue
        rules.append(Rule(TYPE_DOMAIN, domain))
    return rules, skipped


def _source_rules(spec: dict, loyalsoldier_cache: dict) -> tuple[list[Rule], int, str]:
    if "loyalsoldier" in spec:
        names = spec["loyalsoldier"] if isinstance(spec["loyalsoldier"], list) else [spec["loyalsoldier"]]
        if not loyalsoldier_cache:
            loyalsoldier_cache.update(sources.loyalsoldier_geosite())
        rules: list[Rule] = []
        for name in names:
            found = loyalsoldier_cache.get(str(name).lower())
            if found is None:
                raise KeyError(f"категория {name} не найдена в Loyalsoldier geosite.dat")
            rules.extend(found)
        return rules, 0, "loyalsoldier:" + ",".join(str(n) for n in names)

    if "url" in spec:
        url = spec["url"]
        text = sources.http_get_text(url, cache_name=url_cache_name(url))
        rules, skipped = parse_domain_list(text)
        return rules, skipped, f"url:{url}"

    if "file" in spec:
        text = (ROOT / spec["file"]).read_text(encoding="utf-8")
        rules, skipped = parse_dlc_text(text, source=spec["file"])
        return rules, skipped, f"file:{spec['file']}"

    raise ValueError(f"неизвестный тип источника geosite: {spec}")


def build() -> tuple[dict[str, list[Rule]], dict]:
    config = load_yaml("config/geosite.yaml")
    categories_cfg = config.get("categories") or {}
    loyalsoldier_cache: dict = {}

    result: dict[str, list[Rule]] = {}
    stats: dict[str, dict] = {}

    for name, cat_cfg in categories_cfg.items():
        raw: list[Rule] = []
        skipped = 0
        used_sources: list[str] = []
        for spec in (cat_cfg or {}).get("sources") or []:
            rules, bad, desc = _source_rules(spec, loyalsoldier_cache)
            raw.extend(rules)
            skipped += bad
            used_sources.append(desc)

        merged = merge_rules(raw)
        result[name] = merged
        stats[name] = {
            "sources": used_sources,
            "raw": len(raw),
            "entries": len(merged),
            "skipped": skipped,
        }

    # --- ai-overrides (после всех источников) ---
    for change in load_overrides():
        op = change.get("op")
        value = change["value"]
        if op == "add":
            name = change["list"].split("/", 1)[1]
            result.setdefault(name, []).append(rule_from_value(value))
        elif op == "remove":
            name = change["list"].split("/", 1)[1]
            rule = rule_from_value(value)
            result[name] = [r for r in result.get(name, []) if (r.type, r.value) != (rule.type, rule.value)]
        elif op == "move":
            src = change["from"].split("/", 1)[1]
            dst = change["to"].split("/", 1)[1]
            rule = rule_from_value(value)
            result[src] = [r for r in result.get(src, []) if (r.type, r.value) != (rule.type, rule.value)]
            result.setdefault(dst, []).append(rule)
        else:
            raise ValueError(f"неизвестный op в ai-overrides: {op}")

    for name in result:
        result[name] = merge_rules(result[name])

    # --- разрешение пересечений: одна запись — ровно один владелец ---
    policy = load_yaml("config/policy.yaml")
    before = {name: len(rules) for name, rules in result.items()}
    result, conflict_report = resolve_geosite(result, ownership_order(policy, "geosite"))
    for name in result:
        result[name] = merge_rules(result[name])
        if name in stats:
            stats[name]["entries"] = len(result[name])
            stats[name]["deduped"] = before.get(name, 0) - len(result[name])
    LAST_CONFLICTS[:] = conflict_report
    return result, stats


def write_text_lists(result: dict[str, list[Rule]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, rules in result.items():
        lines = [f"# geosite:{name} — {len(rules)} записей (сгенерировано scripts/build_geosite.py)"]
        lines += [rule_to_value(r) for r in rules]
        (out_dir / f"{name}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    cats, st = build()
    for name, s in st.items():
        print(f"geosite:{name:20s} entries={s['entries']:7d} raw={s['raw']} skipped={s['skipped']}")
