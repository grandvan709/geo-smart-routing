"""Загрузка upstream-источников (HTTP + дисковый кэш в .cache/)."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from datio import Rule, decode_geosite, decode_geoip_networks

ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / ".cache"

USER_AGENT = "geo-smart-routing/0.1 (+https://github.com/grandvan709/geo-smart-routing)"

# Свежесть кэша (секунды). По умолчанию 1 час: локально удобно, в CI кэша нет —
# там всё скачивается заново.
CACHE_TTL = int(os.environ.get("GSR_CACHE_TTL", "3600"))

LOYALSOLDIER_GEOSITE_URL = (
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
)
LOYALSOLDIER_GEOIP_URL = (
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
)
RIPE_STAT_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
STEAM_SDR_URL = "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid={appid}"


class FetchError(RuntimeError):
    pass


def http_get(url: str, cache_name: str | None = None, max_age: int | None = None,
             timeout: int = 120, retries: int = 3) -> bytes:
    """GET с ретраями и (опционально) файловым кэшем."""
    max_age = CACHE_TTL if max_age is None else max_age
    cache_path = CACHE_DIR / cache_name if cache_name else None

    if cache_path and cache_path.exists() and max_age > 0:
        age = time.time() - cache_path.stat().st_mtime
        if age <= max_age:
            return cache_path.read_bytes()

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            if cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_bytes(data)
            return data
        except Exception as exc:  # noqa: BLE001 — ретраим любые сетевые ошибки
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise FetchError(f"GET {url}: {last_err}")


def http_get_text(url: str, cache_name: str | None = None, **kwargs) -> str:
    return http_get(url, cache_name=cache_name, **kwargs).decode("utf-8", errors="replace")


def loyalsoldier_geosite() -> dict[str, list[Rule]]:
    """geosite.dat Loyalsoldier: имя категории (в нижнем регистре) -> список Rule."""
    data = http_get(LOYALSOLDIER_GEOSITE_URL, cache_name="loyalsoldier-geosite.dat")
    return {name.lower(): rules for name, rules in decode_geosite(data).items()}


def loyalsoldier_geoip() -> dict[str, list]:
    """geoip.dat Loyalsoldier: имя категории (в нижнем регистре) -> список сетей."""
    data = http_get(LOYALSOLDIER_GEOIP_URL, cache_name="loyalsoldier-geoip.dat")
    return {name.lower(): nets for name, nets in decode_geoip_networks(data).items()}


def ripe_asn_prefixes(asn: int) -> list[str]:
    """Объявленные префиксы ASN по данным stat.ripe.net."""
    url = RIPE_STAT_URL.format(asn=asn)
    raw = http_get(url, cache_name=f"ripe-as{asn}.json", timeout=60)
    payload = json.loads(raw.decode("utf-8"))
    prefixes = payload.get("data", {}).get("prefixes") or []
    return [item["prefix"] for item in prefixes if item.get("prefix")]


def steam_sdr_ips(appid: int = 730) -> list[str]:
    """IP-адреса релеев Steam SDR (GetSDRConfig)."""
    url = STEAM_SDR_URL.format(appid=appid)
    raw = http_get(url, cache_name=f"steam-sdr-{appid}.json", timeout=60)
    payload = json.loads(raw.decode("utf-8"))
    ips: set[str] = set()
    for pop in (payload.get("pops") or {}).values():
        for relay in pop.get("relays") or []:
            if relay.get("ipv4"):
                ips.add(relay["ipv4"])
            if relay.get("ipv6"):
                ips.add(relay["ipv6"])
    return sorted(ips)
