"""Проверка покрытия: эталонные домены/адреса из tests/expected.yaml.

Для каждой строки вычисляется «что реально выиграет» (категория с наименьшим
приоритетом среди совпавших правил) и сравнивается с ожиданием:

    <имя категории>   — должна победить именно эта категория
    direct | proxy | block — должна победить любая категория с этой политикой
    none              — не должно совпасть ничего (уйдёт в default)

Запуск: python scripts/check_coverage.py   (exit 1 — есть расхождения)
"""

from __future__ import annotations

import ipaddress
import re
import sys

import yaml

from common import RELEASE_DIR, ROOT, load_yaml, policy_map, priority_map
from datio import (
    TYPE_DOMAIN,
    TYPE_FULL,
    TYPE_PLAIN,
    TYPE_REGEXP,
    decode_geoip_networks,
    decode_geosite,
)

EXPECTED_PATH = ROOT / "tests" / "expected.yaml"


def _compile_regex(rules):
    cache = {}
    for idx, rule in enumerate(rules):
        if rule.type == TYPE_REGEXP:
            cache[idx] = re.compile(rule.value)
    return cache


def match_geosite(rules, domain: str, regex_cache: dict) -> bool:
    for idx, rule in enumerate(rules):
        if rule.type == TYPE_DOMAIN:
            if domain == rule.value or domain.endswith("." + rule.value):
                return True
        elif rule.type == TYPE_FULL:
            if domain == rule.value:
                return True
        elif rule.type == TYPE_PLAIN:
            if rule.value in domain:
                return True
        elif rule.type == TYPE_REGEXP:
            pattern = regex_cache.get(idx)
            if pattern is not None and pattern.search(domain):
                return True
    return False


def effective_geosite(domain: str, geosite: dict, prio: dict, pol: dict, regex_caches: dict):
    hits = []
    for name, rules in geosite.items():
        if match_geosite(rules, domain, regex_caches[name]):
            hits.append((prio.get(name, 999), name, pol.get(name, "?")))
    if not hits:
        return "none", None
    hits.sort()
    _, name, policy = hits[0]
    return policy, name


def effective_geoip(ip, geoip: dict, prio: dict, pol: dict):
    hits = []
    for name, nets in geoip.items():
        for net in nets:
            if ip.version == net.version and ip in net:
                hits.append((prio.get(name, 999), name, pol.get(name, "?")))
                break
    if not hits:
        return "none", None
    hits.sort()
    _, name, policy = hits[0]
    return policy, name


def check(expected: str, policy: str, category: str | None, label: str) -> bool:
    if expected in ("direct", "proxy", "block", "none"):
        ok = policy == expected
    else:
        ok = category == expected
    if not ok:
        print(f"FAIL  {label}: ожидалось {expected}, получилось {policy} ({category})")
    return ok


def main() -> int:
    policy_cfg = load_yaml("config/policy.yaml")
    prio = priority_map(policy_cfg)
    pol = policy_map(policy_cfg)

    expected = yaml.safe_load(EXPECTED_PATH.read_text(encoding="utf-8")) or {}
    geosite = {k.lower(): v for k, v in decode_geosite((RELEASE_DIR / "geosite.dat").read_bytes()).items()}
    geoip = {k.lower(): v for k, v in decode_geoip_networks((RELEASE_DIR / "geoip.dat").read_bytes()).items()}
    regex_caches = {name: _compile_regex(rules) for name, rules in geosite.items()}

    failures = 0
    total = 0

    for item in expected.get("geosite") or []:
        domain, exp = str(item[0]).lower(), str(item[1])
        total += 1
        policy, category = effective_geosite(domain, geosite, prio, pol, regex_caches)
        if not check(exp, policy, category, f"geosite {domain}"):
            failures += 1

    for item in expected.get("geoip") or []:
        addr, exp = str(item[0]), str(item[1])
        total += 1
        ip = ipaddress.ip_address(addr)
        policy, category = effective_geoip(ip, geoip, prio, pol)
        if not check(exp, policy, category, f"geoip {addr}"):
            failures += 1

    print(f"проверок: {total}, провалов: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
