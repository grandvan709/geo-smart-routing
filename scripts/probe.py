"""«Разведка» для ИИ-аудита: жив ли домен, что отдаёт, чей IP.

Инструменты (без внешних зависимостей, только stdlib):

* ``doh_lookup``  — DNS через DoH (cloudflare-dns.com, JSON): RCODE + A + CNAME;
* ``http_status`` — HTTP(S)-проба: код ответа (GET, читаем 1 байт);
* ``rdap_ip``     — RDAP (rdap.org → RIR): name / country / диапазон сети;
* ``probe_domains`` / ``probe_ips`` — батч с ThreadPoolExecutor.

Результаты — компактные dict'ы, чтобы влезали в payload DeepSeek.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = "geo-smart-routing/0.2 (+https://github.com/grandvan709/geo-smart-routing)"

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def doh_lookup(domain: str, timeout: float = 6.0) -> dict:
    url = ("https://cloudflare-dns.com/dns-query?name="
           + urllib.parse.quote(domain) + "&type=A")
    req = urllib.request.Request(url, headers={"accept": "application/dns-json", "user-agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}
    answers = data.get("Answer") or []
    return {
        "rcode": RCODE_NAMES.get(data.get("Status"), str(data.get("Status"))),
        "a": [x["data"] for x in answers if x.get("type") == 1][:4],
        "cname": [x["data"] for x in answers if x.get("type") == 5][:2],
    }


def http_status(domain: str, timeout: float = 7.0) -> dict:
    """Пробуем https, потом http. Возвращает {"status": int|None, "scheme": ...}."""
    for scheme in ("https", "http"):
        req = urllib.request.Request(f"{scheme}://{domain}/", headers={"user-agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp.read(1)
                return {"status": resp.status, "scheme": scheme}
        except urllib.error.HTTPError as exc:  # noqa: PERF203
            return {"status": exc.code, "scheme": scheme}
        except Exception:  # noqa: BLE001
            continue
    return {"status": None}


def rdap_ip(ip: str, timeout: float = 10.0) -> dict:
    """name / country / range из RDAP (rdap.org → RIPE — с фолбэком)."""
    endpoints = (f"https://rdap.org/ip/{ip}", f"https://rdap.db.ripe.net/ip/{ip}")
    last: str = "none"
    for url in endpoints:
        try:
            req = urllib.request.Request(url, headers={"user-agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return {
                "name": (data.get("name") or "")[:60],
                "country": data.get("country") or "",
                "range": f"{data.get('startAddress', '')}-{data.get('endAddress', '')}",
            }
        except Exception as exc:  # noqa: BLE001
            last = type(exc).__name__
    return {"error": last}


def _batch(fn, items, workers: int = 16) -> list[dict]:
    if not items:
        return []
    with ThreadPoolExecutor(max_workers=min(workers, len(items))) as pool:
        return list(pool.map(fn, items))


def probe_domains(domains: list[str]) -> dict[str, dict]:
    """DNS + HTTP по каждому домену: {domain: {"dns": {...}, "http": {...}}}."""
    domains = list(dict.fromkeys(d for d in domains if d))
    dns = _batch(doh_lookup, domains)
    http = _batch(http_status, domains)
    return {d: {"dns": x, "http": y} for d, x, y in zip(domains, dns, http)}


def probe_ips(ips: list[str]) -> dict[str, dict]:
    ips = list(dict.fromkeys(i for i in ips if i))
    out = _batch(rdap_ip, ips, workers=4)
    return dict(zip(ips, out))
