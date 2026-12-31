"""Общие мелочи для скриптов сборки."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RELEASE_DIR = ROOT / "release"


def setup_console() -> None:
    """Windows-консоль (cp1251) не печатает ∩/—: переключаем stdout/stderr на UTF-8."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


setup_console()


def load_yaml(rel_path: str) -> dict:
    path = ROOT / rel_path
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def url_cache_name(url: str) -> str:
    return "url-" + hashlib.sha1(url.encode("utf-8")).hexdigest()[:16]


def policy_map(policy: dict) -> dict[str, str]:
    """Имя категории -> политика (direct/proxy/block). geosite и geoip вместе."""
    pol: dict[str, str] = {}
    for kind in ("geosite", "geoip"):
        pol.update((policy.get("categories") or {}).get(kind) or {})
    return pol


def priority_map(policy: dict) -> dict[str, int]:
    """Уникальный приоритет категории: порядок из policy.yaml (1 — первое правило)."""
    prio: dict[str, int] = {}
    for block in policy.get("priority") or []:
        for name in block:
            if name not in prio:
                prio[name] = len(prio) + 1
    return prio
