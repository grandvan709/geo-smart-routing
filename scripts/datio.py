"""Модель и кодек geoip.dat / geosite.dat (формат v2ray / Xray).

Формат (routercommon.proto):

    message GeoIPList  { repeated GeoIP  entry = 1; }
    message GeoIP      { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3; }
    message CIDR       { bytes ip = 1; uint32 prefix = 2; }

    message GeoSiteList{ repeated GeoSite entry = 1; }
    message GeoSite    { string country_code = 1; repeated Domain domain = 2; }
    message Domain     { Type type = 1; string value = 2; repeated Attribute attribute = 3; }
    enum Type          { Plain = 0; Regex = 1; Domain = 2; Full = 3; }
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from gpb import field_bytes, field_string, field_varint, parse_fields

# --------------------------------------------------------------------------- geosite

TYPE_PLAIN = 0
TYPE_REGEXP = 1
TYPE_DOMAIN = 2
TYPE_FULL = 3

TYPE_BY_PREFIX = {
    "keyword": TYPE_PLAIN,
    "plain": TYPE_PLAIN,
    "regexp": TYPE_REGEXP,
    "regex": TYPE_REGEXP,
    "domain": TYPE_DOMAIN,
    "full": TYPE_FULL,
}
PREFIX_BY_TYPE = {0: "keyword", 1: "regexp", 2: "domain", 3: "full"}

_DOMAIN_RE = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*$")


@dataclass(frozen=True)
class Rule:
    """Одно правило geosite: type (0..3), value и сырые Attribute-сообщения (как есть)."""

    type: int
    value: str
    attrs: tuple[bytes, ...] = field(default_factory=tuple)


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if value.startswith("."):
        value = value[1:]
    return value


def is_valid_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(value)) and "." in value


def encode_rule(rule: Rule) -> bytes:
    out = bytearray()
    if rule.type:
        out += field_varint(1, rule.type)
    out += field_string(2, rule.value)
    for attr in rule.attrs:
        out += field_bytes(3, attr)
    return bytes(out)


def encode_geosite(categories: dict[str, list[Rule]]) -> bytes:
    out = bytearray()
    for name, rules in categories.items():
        # Xray приводит код из конфига к ВЕРХНЕМУ регистру и ищет его в дате как есть,
        # поэтому в файле имена всегда UPPERCASE (конфиги/политика — строчные).
        entry = bytearray(field_string(1, name.upper()))
        for rule in rules:
            entry += field_bytes(2, encode_rule(rule))
        out += field_bytes(1, bytes(entry))
    return bytes(out)


def decode_geosite(data: bytes) -> dict[str, list[Rule]]:
    out: dict[str, list[Rule]] = {}
    for fnum, entry in parse_fields(data):
        if fnum != 1 or not isinstance(entry, bytes):
            continue
        name = ""
        rules: list[Rule] = []
        for f2, v2 in parse_fields(entry):
            if f2 == 1 and isinstance(v2, bytes):
                name = v2.decode("utf-8")
            elif f2 == 2 and isinstance(v2, bytes):
                rtype = TYPE_DOMAIN
                value = ""
                attrs: list[bytes] = []
                for f3, v3 in parse_fields(v2):
                    if f3 == 1 and isinstance(v3, int):
                        rtype = v3
                    elif f3 == 2 and isinstance(v3, bytes):
                        value = v3.decode("utf-8")
                    elif f3 == 3 and isinstance(v3, bytes):
                        attrs.append(v3)
                rules.append(Rule(rtype, value, tuple(attrs)))
        out[name] = rules
    return out


def attr_bytes(key: str) -> bytes:
    """Attribute { key: key, bool_value: true } — как в v2fly DLC (@ads и т.п.)."""
    return field_string(1, key) + field_varint(2, 1)


def rule_from_value(value: str) -> Rule:
    """Строка вида 'domain:example.com' / 'example.com' / 'keyword:ads' -> Rule."""
    value = value.strip()
    if ":" in value:
        prefix, rest = value.split(":", 1)
        rtype = TYPE_BY_PREFIX.get(prefix.lower())
        if rtype is None:
            raise ValueError(f"unknown rule prefix: {value!r}")
    else:
        rtype, rest = TYPE_DOMAIN, value
    if rtype in (TYPE_DOMAIN, TYPE_FULL):
        rest = normalize_domain(rest)
    return Rule(rtype, rest)


def rule_to_value(rule: Rule) -> str:
    return f"{PREFIX_BY_TYPE.get(rule.type, 'domain')}:{rule.value}"
def parse_dlc_text(text: str, source: str = "<text>") -> tuple[list[Rule], int]:
    """Парсит файл в формате v2fly domain-list-community.

    Возвращает (правила, число пропущенных строк).
    """
    rules: list[Rule] = []
    skipped = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("include:"):
            raise ValueError(f"{source}:{lineno}: include: не поддерживается ({line!r})")
        parts = line.split()
        spec = parts[0]
        attrs: list[bytes] = []
        for token in parts[1:]:
            if token.startswith("@"):
                attrs.append(attr_bytes(token[1:]))
            else:
                raise ValueError(f"{source}:{lineno}: непонятный токен {token!r}")
        try:
            rule = rule_from_value(spec)
        except ValueError as exc:
            raise ValueError(f"{source}:{lineno}: {exc}") from exc
        if rule.type in (TYPE_DOMAIN, TYPE_FULL) and not is_valid_domain(rule.value):
            skipped += 1
            continue
        if not rule.value:
            skipped += 1
            continue
        rules.append(Rule(rule.type, rule.value, tuple(sorted(set(attrs)))))
    return rules, skipped


def merge_rules(rules) -> list[Rule]:
    """Дедуп по (type, value), атрибуты объединяются; результат отсортирован."""
    merged: dict[tuple[int, str], set[bytes]] = {}
    for rule in rules:
        key = (rule.type, rule.value)
        merged.setdefault(key, set()).update(rule.attrs)
    out = [Rule(t, v, tuple(sorted(a))) for (t, v), a in merged.items()]
    out.sort(key=lambda r: (r.type, r.value))
    return out


# ----------------------------------------------------------------------------- geoip

def encode_geoip(categories: dict[str, list]) -> bytes:
    """categories: имя -> отсортированный список ipaddress.IPv4Network/IPv6Network."""
    out = bytearray()
    for name, nets in categories.items():
        entry = bytearray(field_string(1, name.upper()))
        for net in nets:
            cidr = field_bytes(1, net.network_address.packed) + field_varint(2, net.prefixlen)
            entry += field_bytes(2, cidr)
        out += field_bytes(1, bytes(entry))
    return bytes(out)


def decode_geoip(data: bytes) -> dict[str, list[tuple[bytes, int]]]:
    out: dict[str, list[tuple[bytes, int]]] = {}
    for fnum, entry in parse_fields(data):
        if fnum != 1 or not isinstance(entry, bytes):
            continue
        name = ""
        cidrs: list[tuple[bytes, int]] = []
        for f2, v2 in parse_fields(entry):
            if f2 == 1 and isinstance(v2, bytes):
                name = v2.decode("utf-8")
            elif f2 == 2 and isinstance(v2, bytes):
                ip = b""
                plen = 0
                for f3, v3 in parse_fields(v2):
                    if f3 == 1 and isinstance(v3, bytes):
                        ip = v3
                    elif f3 == 2 and isinstance(v3, int):
                        plen = v3
                if ip:
                    cidrs.append((ip, plen))
        out[name] = cidrs
    return out


def decode_geoip_networks(data: bytes) -> dict[str, list]:
    """decode_geoip + преобразование в объекты ipaddress."""
    out: dict[str, list] = {}
    for name, cidrs in decode_geoip(data).items():
        nets = []
        for ip, plen in cidrs:
            nets.append(ipaddress.ip_network((int.from_bytes(ip, "big"), plen)))
        out[name] = nets
    return out


def parse_cidr_text(text: str, source: str = "<text>") -> tuple[list, int]:
    """Парсит текстовый список CIDR (по строке). Возвращает (сети, число пропусков)."""
    nets = []
    skipped = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            skipped += 1
            continue
        nets.append(net)
    return nets, skipped


def collapse_networks(nets) -> list:
    """Дедуп + агрегация (вложенные убираются, соседние блоки склеиваются)."""
    v4 = sorted({n for n in nets if n.version == 4}, key=lambda n: (int(n.network_address), n.prefixlen))
    v6 = sorted({n for n in nets if n.version == 6}, key=lambda n: (int(n.network_address), n.prefixlen))
    out = []
    if v4:
        out.extend(ipaddress.collapse_addresses(v4))
    if v6:
        out.extend(ipaddress.collapse_addresses(v6))
    return out

