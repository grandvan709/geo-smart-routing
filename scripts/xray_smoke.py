"""Smoke-тест Xray: `xray run -test` на конфиге, который ссылается на ВСЕ категории.

Ловит опечатки/пропажи в именах категорий (geoip:steam, geosite:whitelist и т.п.):
если категории нет в нашем дате — Xray упадёт с ошибкой.

Запуск: python scripts/xray_smoke.py
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path

import sources
from common import RELEASE_DIR, ROOT, load_yaml, policy_map, priority_map

XRAY_RELEASES = "https://github.com/XTLS/Xray-core/releases/latest/download"
SMOKE_CONFIG = ROOT / "tests" / "xray-smoke.json"


def xray_asset_name() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        return "Xray-windows-64.zip"
    if machine in ("aarch64", "arm64"):
        return "Xray-linux-arm64-v8a.zip"
    return "Xray-linux-64.zip"


def ensure_xray() -> Path:
    asset = xray_asset_name()
    out_dir = ROOT / ".cache" / "xray"
    binary = out_dir / ("xray.exe" if platform.system().lower() == "windows" else "xray")
    if binary.exists():
        return binary
    blob = sources.http_get(f"{XRAY_RELEASES}/{asset}", cache_name=f"xray-{asset}")
    out_dir.mkdir(parents=True, exist_ok=True)
    zip_path = out_dir / asset
    zip_path.write_bytes(blob)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(out_dir)
    zip_path.unlink(missing_ok=True)
    if not binary.exists():
        raise RuntimeError(f"xray binary not found in {out_dir} after extracting {asset}")
    if platform.system().lower() != "windows":
        binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
    return binary


def build_smoke_config() -> dict:
    policy = load_yaml("config/policy.yaml")
    geoip_cats = set((load_yaml("config/geoip.yaml").get("categories") or {}).keys())
    geosite_cats = set((load_yaml("config/geosite.yaml").get("categories") or {}).keys())
    prio = priority_map(policy)
    pol = policy_map(policy)

    rules = []
    for name in sorted(prio, key=lambda n: prio[n]):
        domains = [f"geosite:{name}"] if name in geosite_cats else []
        ips = [f"geoip:{name}"] if name in geoip_cats else []
        if not domains and not ips:
            continue
        rule: dict = {}
        if domains:
            rule["domain"] = domains
        if ips:
            rule["ip"] = ips
        policy_name = pol.get(name, "direct")
        rule["outboundTag"] = {"proxy": "proxy", "block": "block"}.get(policy_name, "direct")
        rules.append(rule)

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": True}}
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "proxy", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def main() -> int:
    binary = ensure_xray()

    config = build_smoke_config()
    SMOKE_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    SMOKE_CONFIG.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Xray берёт geoip.dat/geosite.dat из XRAY_LOCATION_ASSET
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = str(RELEASE_DIR)

    result = subprocess.run(
        [str(binary), "run", "-test", "-c", str(SMOKE_CONFIG)],
        capture_output=True, text=True, env=env, cwd=str(RELEASE_DIR),
    )
    out = (result.stdout or "") + (result.stderr or "")
    print(out.strip())
    ok = result.returncode == 0 and "Configuration OK" in out
    print("XRAY SMOKE:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
