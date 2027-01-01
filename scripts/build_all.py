"""Полная сборка: geoip.dat + geosite.dat + текстовые листинги + MANIFEST.json + sha256.

Запуск:  python scripts/build_all.py
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import build_geoip
import build_geosite
from common import RELEASE_DIR, ROOT
from datio import encode_geoip, encode_geosite

PREV_MANIFEST = ROOT / ".cache" / "prev-manifest.json"
CONFLICTS_PATH = ROOT / ".cache" / "conflicts-report.json"


def print_conflicts(conflicts: dict) -> None:
    """Краткая сводка: кто у кого что забрал при разрешении пересечений."""
    for kind in ("geosite", "geoip"):
        rows = conflicts.get(kind) or []
        removed = sum(r["removed"] for r in rows)
        print(f"[{kind}] пересечений устранено: {removed} (пар: {len(rows)})")
        for row in rows[:12]:
            print(f"   {row['winner']} > {row['loser']}: -{row['removed']}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_sha256sum(path: Path) -> str:
    digest = sha256_hex(path.read_bytes())
    (path.parent / (path.name + ".sha256sum")).write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return digest


def load_prev() -> dict | None:
    if PREV_MANIFEST.exists():
        try:
            return json.loads(PREV_MANIFEST.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return None
    return None


def print_delta(prev: dict | None, manifest: dict) -> None:
    if not prev:
        print("(предыдущего MANIFEST.json нет — дельты не считаю)")
        return
    for kind in ("geoip", "geosite"):
        prev_cats = prev.get(kind, {}).get("categories", {})
        cur_cats = manifest[kind]["categories"]
        changed = []
        for name, cur in cur_cats.items():
            before = prev_cats.get(name, {}).get("entries", 0)
            if before != cur["entries"]:
                changed.append(f"{name}: {before} -> {cur['entries']} ({cur['entries'] - before:+d})")
        for name in prev_cats:
            if name not in cur_cats:
                changed.append(f"{name}: удалена (было {prev_cats[name].get('entries')})")
        print(f"[{kind}] изменений категорий: {len(changed)}")
        for line in changed[:40]:
            print("   ", line)


def main() -> int:
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    geoip_cats, geoip_stats = build_geoip.build()
    geosite_cats, geosite_stats = build_geosite.build()

    conflicts = {"geosite": build_geosite.LAST_CONFLICTS, "geoip": build_geoip.LAST_CONFLICTS}
    CONFLICTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFLICTS_PATH.write_text(json.dumps(conflicts, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    geoip_blob = encode_geoip(geoip_cats)
    geosite_blob = encode_geosite(geosite_cats)

    geoip_path = RELEASE_DIR / "geoip.dat"
    geosite_path = RELEASE_DIR / "geosite.dat"
    geoip_path.write_bytes(geoip_blob)
    geosite_path.write_bytes(geosite_blob)

    build_geoip.write_text_lists(geoip_cats, RELEASE_DIR / "geoip")
    build_geosite.write_text_lists(geosite_cats, RELEASE_DIR / "geosite")

    geoip_sha = write_sha256sum(geoip_path)
    geosite_sha = write_sha256sum(geosite_path)

    manifest = {
        "version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "geoip": {
            "file": "geoip.dat",
            "size": len(geoip_blob),
            "sha256": geoip_sha,
            "categories": {
                name: {
                    "entries": geoip_stats[name]["entries"],
                    "v4": geoip_stats[name]["v4"],
                    "v6": geoip_stats[name]["v6"],
                    "raw": geoip_stats[name]["raw"],
                    "deduped": geoip_stats[name].get("deduped", 0),
                    "sources": geoip_stats[name]["sources"],
                }
                for name in geoip_cats
            },
        },
        "geosite": {
            "file": "geosite.dat",
            "size": len(geosite_blob),
            "sha256": geosite_sha,
            "categories": {
                name: {
                    "entries": geosite_stats[name]["entries"],
                    "raw": geosite_stats[name]["raw"],
                    "deduped": geosite_stats[name].get("deduped", 0),
                    "sources": geosite_stats[name]["sources"],
                }
                for name in geosite_cats
            },
        },
    }
    (RELEASE_DIR / "MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )

    print(f"geoip.dat   {len(geoip_blob):>9d} bytes  sha256={geoip_sha}  categories={len(geoip_cats)}")
    print(f"geosite.dat {len(geosite_blob):>9d} bytes  sha256={geosite_sha}  categories={len(geosite_cats)}")
    print_conflicts(conflicts)
    print_delta(load_prev(), manifest)
    print(f"release/ -> {RELEASE_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
