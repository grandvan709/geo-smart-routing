"""Разрешение пересечений категорий: одна запись — ровно один владелец.

Порядок владения (ownership) задан в config/policy.yaml:

    ownership:
      geosite: [категория-1, ..., категория-N]
      geoip:   [...]

Кто раньше в списке — тот и владеет записью, у остальных она удаляется:

* geosite — точные дубли (type, value); плюс внутри категории убираются
  «поглощённые» записи (domain:x покрывает sub.x в той же категории).
  Cross-category «покрытие» НЕ трогаем: TLD-правило geosite:ru (`domain:ru`)
  покрывает 23 тыс. заблокированных .ru-доменов из rkn-blocked, но они должны
  оставаться в proxy (правило rkn-blocked в Xray идёт раньше правила ru);
* geoip — вычитание сетей: из менее приоритетной категории удаляются
  пересекающиеся куски (CIDR-арифметика).

Побочный выход — отчёт об устранённых пересечениях (кто у кого что забрал);
его пишет build_all в .cache/conflicts-report.json, а ИИ-аудит использует
как «карту владения» для перепроверки решений.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from typing import Iterable

import ipaddress

from datio import TYPE_DOMAIN, TYPE_FULL, Rule, collapse_networks


def ownership_order(policy: dict, kind: str) -> list[str]:
    raw = (policy.get("ownership") or {}).get(kind) or []
    return [str(name) for name in raw]


def _ranks(order: list[str]) -> dict[str, int]:
    return {name: i for i, name in enumerate(order)}


# ----------------------------------------------------------------------- geosite


def _ancestors(domain: str) -> Iterable[str]:
    """example.com -> ['com'] (для a.b.example.com: b.example.com, example.com, com)."""
    parts = domain.split(".")
    for i in range(1, len(parts)):
        yield ".".join(parts[i:])


def resolve_geosite(cats: dict[str, list[Rule]], order: list[str]) -> tuple[dict[str, list[Rule]], list[dict]]:
    """Убирает пересечения geosite-категорий по порядку владения.

    Возвращает (новые категории, отчёт).
    """
    rank = _ranks(order)
    chosen = {name: list(rules) for name, rules in cats.items()}

    # --- 1) точные дубли (type, value) -------------------------------------
    owners: dict[tuple[int, str], list[str]] = defaultdict(list)
    for name, rules in chosen.items():
        if name not in rank:
            continue
        for rule in rules:
            owners[(rule.type, rule.value)].append(name)

    report: dict[tuple[str, str], int] = defaultdict(int)
    drop: dict[str, set[tuple[int, str]]] = defaultdict(set)
    for key, names in owners.items():
        if len(names) < 2:
            continue
        winner = min(names, key=lambda n: (rank[n], n))
        for other in names:
            if other == winner:
                continue
            drop[other].add(key)
            report[(winner, other)] += 1
    for name, keys in drop.items():
        if keys:
            chosen[name] = [r for r in chosen[name] if (r.type, r.value) not in keys]

    # --- 2) внутрикатегорийное поглощение: domain:x покрывает sub.x (та же категория) ---
    #
    # Cross-category «покрытие» НЕ дедуплицируем сознательно: у geosite:ru есть
    # TLD-правило `domain:ru`, которое «покрывало» бы 23 тыс. заблокированных
    # .ru-доменов из rkn-blocked — но они ДОЛЖНЫ оставаться в proxy (правило
    # rkn-blocked идёт в Xray раньше правила ru).
    for name, rules in chosen.items():
        doms = {r.value for r in rules if r.type == TYPE_DOMAIN}
        if not doms:
            continue
        kept = []
        for rule in rules:
            if rule.type == TYPE_DOMAIN and any(anc in doms for anc in _ancestors(rule.value)):
                report[(name, name)] += 1
                continue
            if rule.type == TYPE_FULL and rule.value in doms:
                report[(name, name)] += 1
                continue
            kept.append(rule)
        chosen[name] = kept

    report_list = [
        {"winner": winner, "loser": loser, "removed": count}
        for (winner, loser), count in sorted(report.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return chosen, report_list


# ------------------------------------------------------------------------- geoip


def _cut(net, claimed: list[tuple[int, int, str]], starts: list[int],
         name: str, report: dict[tuple[str, str], int]) -> list:
    """Возвращает куски `net`, не занятые `claimed` (непересекающиеся интервалы)."""
    s = int(net.network_address)
    e = int(net.broadcast_address)
    idx = bisect_right(starts, s) - 1
    if idx < 0:
        idx = 0
    cur = s
    pieces: list[tuple[int, int]] = []
    j = idx
    total = len(claimed)
    while j < total and claimed[j][0] <= e:
        cs, ce, cname = claimed[j]
        if ce >= cur:
            if cs > cur:
                pieces.append((cur, min(cs - 1, e)))
            report[(cname, name)] += 1
            cur = ce + 1
            if cur > e:
                break
        j += 1
    if cur <= e:
        pieces.append((cur, e))
    if not pieces:
        return []
    if len(pieces) == 1 and pieces[0] == (s, e):
        return [net]
    addr_cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
    out = []
    for ps, pe in pieces:
        out.extend(ipaddress.summarize_address_range(addr_cls(ps), addr_cls(pe)))
    return out


def resolve_geoip(cats: dict[str, list], order: list[str]) -> tuple[dict[str, list], list[dict]]:
    """Вычитает из менее приоритетных geoip-категорий сети более приоритетных владельцев."""
    rank = _ranks(order)
    names = [n for n in cats if n in rank]
    names.sort(key=lambda n: (rank[n], n))
    rest = [n for n in cats if n not in rank]

    chosen: dict[str, list] = {}
    claimed: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
    report: dict[tuple[str, str], int] = defaultdict(int)

    for name in names:
        nets = collapse_networks(cats[name])
        kept: list = []
        for version in (4, 6):
            mine = [n for n in nets if n.version == version]
            if not mine:
                continue
            cl = claimed[version]
            starts = [c[0] for c in cl]
            for net in mine:
                kept.extend(_cut(net, cl, starts, name, report))
        chosen[name] = collapse_networks(kept)
        for version in (4, 6):
            claimed[version].extend(
                (int(n.network_address), int(n.broadcast_address), name)
                for n in chosen[name] if n.version == version
            )
            claimed[version].sort(key=lambda t: t[0])

    for name in rest:
        chosen[name] = cats[name]

    report_list = [
        {"winner": winner, "loser": loser, "removed": count}
        for (winner, loser), count in sorted(report.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return chosen, report_list

