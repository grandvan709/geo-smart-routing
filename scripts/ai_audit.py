"""Ежедневный ИИ-аудит: DeepSeek предлагает точечные правки категорий -> data/ai-overrides.json.

Запуск:
    DEEPSEEK_API_KEY=... python scripts/ai_audit.py
    python scripts/ai_audit.py --dry-run     (без применения и без записи)

Шаги:
  1. сводка: категории (размер/дельта к прошлому MANIFEST), data/requests.txt,
     «кандидаты на удаление» — случайная выборка доменов, не резолвящихся (NXDOMAIN);
  2. prompt (scripts/prompts/ai_audit.md) + сводка -> DeepSeek (deepseek-chat) -> строгий JSON-патч;
  3. валидация: белый список категорий, лимиты, формат value;
  4. применение в data/ai-overrides.json (кроме confidence: low) + пересборка и валидация
     (при ошибке — откат);
  5. .cache/audit-result.json (mode: commit | pr | none) + краткий отчёт в stdout/Telegram.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import ROOT, RELEASE_DIR, load_yaml
import probe
from conflicts import ownership_order
from datio import TYPE_DOMAIN, TYPE_FULL, decode_geosite, decode_geoip_networks, is_valid_domain, rule_from_value

PROMPT_PATH = ROOT / "scripts" / "prompts" / "ai_audit.md"
OVERRIDES_PATH = ROOT / "data" / "ai-overrides.json"
REQUESTS_PATH = ROOT / "data" / "requests.txt"
PREV_MANIFEST = ROOT / ".cache" / "prev-manifest.json"
RESULT_PATH = ROOT / ".cache" / "audit-result.json"

DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
MODEL = os.environ.get("DEEPSEEK_MODEL", "deepseek-chat")
MAX_TOKENS_TOTAL = int(os.environ.get("AI_AUDIT_MAX_TOKENS", "60000"))

ALLOWED_GEOSITE = ["youtube", "telegram", "google", "cloudflare", "meta", "twitter", "github",
                   "twitch", "twitch-ads", "geoblock", "rkn-blocked", "steam", "epicgames",
                   "riot", "blizzard", "escapefromtarkov", "faceit", "ea", "ubisoft", "gog"]
ALLOWED_GEOIP = ["rkn-blocked", "geoblock", "google", "telegram", "cloudflare", "meta", "twitter"]

#: сюда можно ТОЛЬКО переносить (move): «это на самом деле российское — в ru/whitelist»
MOVE_INTO_EXTRA = ["geosite/whitelist", "geosite/ru"]

LIMITS = {"add": 50, "remove": 50, "move": 10, "per_category_ratio": 0.10}
DEAD_SAMPLE_PER_CATEGORY = int(os.environ.get("AI_AUDIT_DEAD_SAMPLE", "25"))
SAMPLE_PER_CATEGORY = int(os.environ.get("AI_AUDIT_SAMPLE", "8"))
GEOIP_SAMPLE_PER_CATEGORY = int(os.environ.get("AI_AUDIT_GEOIP_SAMPLE", "4"))
DNS_SERVER = os.environ.get("AI_AUDIT_DNS_SERVER", "1.1.1.1")
CONFLICTS_PATH = ROOT / ".cache" / "conflicts-report.json"


def dns_rcode(domain: str, server: str = DNS_SERVER, timeout: float = 3.0):
    """RCODE A-запроса (0=NOERROR, 3=NXDOMAIN), None — нет ответа/ошибка."""
    try:
        tid = random.randint(0, 0xFFFF)
        q = b"".join(bytes([len(p)]) + p.encode("idna") for p in domain.split(".")) + b"\x00"
        pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (server, 53))
            data, _ = s.recvfrom(512)
        finally:
            s.close()
        if len(data) < 4:
            return None
        flags = struct.unpack(">H", data[2:4])[0]
        return flags & 0xF
    except Exception:  # noqa: BLE001
        return None


def domain_entries(rules) -> list[str]:
    return [r.value for r in rules if r.type in (TYPE_DOMAIN, TYPE_FULL)]


def dead_candidates(geosite: dict, allowed: list[str], sample: int) -> dict[str, list[str]]:
    """Случайная выборка доменов из изменяемых категорий -> только NXDOMAIN."""
    out: dict[str, list[str]] = {}
    pending: list[tuple[str, str]] = []
    for name in allowed:
        rules = geosite.get(name) or []
        domains = domain_entries(rules)
        if not domains:
            continue
        for dom in random.sample(domains, min(sample, len(domains))):
            pending.append((name, dom))

    with ThreadPoolExecutor(max_workers=24) as pool:
        rcodes = list(pool.map(lambda p: dns_rcode(p[1]), pending))

    for (cat, dom), rc in zip(pending, rcodes):
        if rc == 3:
            out.setdefault(cat, []).append(dom)
    return out


# ------------------------------------------------------------ samples / tips


def domain_samples(geosite: dict, allowed: list[str], sample: int) -> dict[str, list[str]]:
    """Случайная выборка доменов по категориям — для поиска неверных классификаций."""
    out: dict[str, list[str]] = {}
    for name in allowed:
        domains = domain_entries(geosite.get(name) or [])
        if domains:
            out[name] = sorted(random.sample(domains, min(sample, len(domains))))
    return out


def geoip_samples(geoip: dict, sample: int) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name in ALLOWED_GEOIP:
        nets = geoip.get(name) or []
        if nets:
            out[name] = [str(n) for n in random.sample(nets, min(sample, len(nets)))]
    return out


def _domain_index(geosite: dict) -> dict[str, str]:
    """domain-правило -> категория (для быстрого «где лежит домен»)."""
    idx: dict[str, str] = {}
    for name, rules in geosite.items():
        for r in rules:
            if r.type == TYPE_DOMAIN:
                idx.setdefault(r.value, name)
    return idx


def categories_of(domain: str, idx: dict[str, str]) -> list[str]:
    hits: list[str] = []
    cur = domain.lower()
    while True:
        cat = idx.get(cur)
        if cat and cat not in hits:
            hits.append(cat)
        if "." not in cur:
            break
        cur = cur.split(".", 1)[1]
    return hits


def enrich_requests(requests: list[dict], idx: dict[str, str]) -> list[dict]:
    """Добавляет к жалобам доказательства: DNS/HTTP (домен) или RDAP (IP)."""
    if not requests:
        return requests
    doms, ips = [], []
    for item in requests:
        val = str(item.get("value", "")).strip()
        if not val:
            continue
        host = val.split("/")[0]
        try:
            ipaddress.ip_address(host)
            ips.append(host)
        except ValueError:
            doms.append(val)
    dom_probe = probe.probe_domains(doms)
    ip_probe = probe.probe_ips(ips)
    out = []
    for item in requests:
        val = str(item.get("value", "")).strip()
        entry = dict(item)
        host = val.split("/")[0]
        if val in dom_probe:
            d = dom_probe[val]
            entry["dns"] = d["dns"].get("rcode")
            entry["a"] = d["dns"].get("a")
            entry["http"] = d["http"].get("status")
            entry["in"] = categories_of(val, idx)
        elif host in ip_probe:
            entry["rdap"] = ip_probe[host]
        out.append(entry)
    return out


def load_conflicts() -> dict:
    """Топ устранённых пересечений (кто у кого что забрал) — для перепроверки владения."""
    if not CONFLICTS_PATH.exists():
        return {}
    try:
        data = json.loads(CONFLICTS_PATH.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    return {kind: (rows or [])[:10] for kind, rows in data.items()}


# ------------------------------------------------------------------ input

def load_requests() -> list[dict]:
    out: list[dict] = []
    if not REQUESTS_PATH.exists():
        return out
    for raw in REQUESTS_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        comment = ""
        if "#" in line:
            line, comment = line.split("#", 1)
        out.append({"value": line.strip(), "comment": comment.strip()})
    return out


def load_manifest_stats() -> list[dict]:
    cur = json.loads((RELEASE_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
    prev = None
    if PREV_MANIFEST.exists():
        try:
            prev = json.loads(PREV_MANIFEST.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            prev = None
    policy = load_yaml("config/policy.yaml")
    pol: dict[str, str] = {}
    for kind in ("geosite", "geoip"):
        pol.update((policy.get("categories") or {}).get(kind) or {})

    stats: list[dict] = []
    for kind in ("geosite", "geoip"):
        section = cur.get(kind) or {}
        prev_cats = ((prev or {}).get(kind) or {}).get("categories") or {}
        for name, info in (section.get("categories") or {}).items():
            entries = int(info.get("entries", 0))
            before = int((prev_cats.get(name) or {}).get("entries", entries))
            stats.append({"list": f"{kind}/{name}", "entries": entries,
                          "delta": entries - before, "policy": pol.get(name)})
    return stats


def last_overrides(n: int = 20) -> list[dict]:
    if not OVERRIDES_PATH.exists():
        return []
    payload = json.loads(OVERRIDES_PATH.read_text(encoding="utf-8"))
    return (payload.get("changes") or [])[-n:]


def build_payload(stats: list[dict], requests: list[dict], dead: dict, extra: dict | None = None) -> dict:
    extra = extra or {}
    return {
        "date": time.strftime("%Y-%m-%d", time.gmtime()),
        "categories": stats,
        "requests": requests,
        "dead_candidates": dead,
        "samples": extra.get("samples") or {},
        "geoip_samples": extra.get("geoip_samples") or {},
        "ownership": extra.get("ownership") or {},
        "resolved_conflicts": extra.get("resolved") or {},
        "allowed": {"geosite": sorted(ALLOWED_GEOSITE), "geoip": sorted(ALLOWED_GEOIP)},
        "move_into_only": MOVE_INTO_EXTRA,
        "limits": LIMITS,
        "overrides": last_overrides(20),
    }


# ------------------------------------------------------------------ model

def call_model(prompt: str, payload: dict, api_key: str) -> tuple[dict, dict]:
    body = {
        "model": MODEL,
        "messages": [{"role": "system", "content": prompt},
                     {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}],
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "max_tokens": 8000,
    }
    req = urllib.request.Request(
        DEEPSEEK_URL, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    usage = data.get("usage") or {}
    content = data["choices"][0]["message"]["content"]
    if isinstance(content, dict):
        return content, usage
    text = str(content).strip()
    if text.startswith("```"):
        text = re.sub(r"^```[A-Za-z]*\n?", "", text)
        text = re.sub(r"\n?```$", "", text).strip()
    return json.loads(text), usage


# ------------------------------------------------------------- validation

KIND_PREFIX = {0: "keyword", 1: "regexp", 2: "domain", 3: "full"}


def normalize_value(kind: str, value: str) -> str:
    value = str(value).strip()
    if kind == "geosite":
        rule = rule_from_value(value if ":" in value else f"domain:{value}")
        if rule.type in (2, 3) and not is_valid_domain(rule.value):
            raise ValueError(f"bad domain: {value!r}")
        if rule.type in (0, 1) and not rule.value:
            raise ValueError(f"empty value: {value!r}")
        return f"{KIND_PREFIX[rule.type]}:{rule.value}"
    num = value.split(":", 1)[1] if value.startswith("cidr:") else value
    return f"cidr:{ipaddress.ip_network(num, strict=False)}"


def validate_changes(raw: dict, stats: list[dict]) -> tuple[list[dict], list[str], bool]:
    """Вернёт (принятые правки, причины отказа, large_flag)."""
    allowed = {f"geosite/{c}" for c in ALLOWED_GEOSITE} | {f"geoip/{c}" for c in ALLOWED_GEOIP}
    entries = {s["list"]: s["entries"] for s in stats}
    counts = {"add": 0, "remove": 0, "move": 0}
    per_cat: dict[str, int] = {}
    accepted: list[dict] = []
    rejected: list[str] = []

    for ch in raw.get("changes") or []:
        if not isinstance(ch, dict):
            rejected.append(f"not an object: {ch!r}")
            continue
        op = ch.get("op")
        if op not in counts:
            rejected.append(f"bad op {op!r}")
            continue
        if op == "move":
            src, dst = ch.get("from"), ch.get("to")
            if src not in allowed or (dst not in allowed and dst not in MOVE_INTO_EXTRA):
                rejected.append(f"move: list not allowed ({src} -> {dst})")
                continue
            target = dst
        else:
            target = ch.get("list")
            if target not in allowed:
                rejected.append(f"{op}: list not allowed ({target})")
                continue
        try:
            value = normalize_value(target.split("/", 1)[0], ch.get("value", ""))
        except Exception as exc:  # noqa: BLE001
            rejected.append(f"{op} {target} {ch.get('value')!r}: {exc}")
            continue
        if counts[op] >= LIMITS[op]:
            rejected.append(f"limit {op} exceeded ({LIMITS[op]})")
            continue
        counts[op] += 1
        key = target
        per_cat[key] = per_cat.get(key, 0) + 1
        item = {"op": op, "value": value, "reason": str(ch.get("reason", ""))[:300],
                "source": str(ch.get("source", "ai-audit"))[:80]}
        if op == "move":
            item["from"], item["to"] = ch.get("from"), ch.get("to")
        else:
            item["list"] = target
        accepted.append(item)

    large = any(cnt >= 10 and cnt > LIMITS["per_category_ratio"] * max(entries.get(cat, 0), 1)
                for cat, cnt in per_cat.items())
    return accepted, rejected, large


# ----------------------------------------------------------------- apply

def apply_changes(changes: list[dict], confidence: str) -> None:
    payload = json.loads(OVERRIDES_PATH.read_text(encoding="utf-8"))
    payload.setdefault("changes", [])
    today = time.strftime("%Y-%m-%d", time.gmtime())
    for ch in changes:
        entry = dict(ch)
        entry["confidence"] = confidence
        entry["date"] = today
        payload["changes"].append(entry)
    OVERRIDES_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def rebuild_ok() -> tuple[bool, str]:
    for script in ("scripts/build_all.py", "scripts/validate.py", "scripts/check_coverage.py"):
        r = subprocess.run([sys.executable, script], cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            tail = ((r.stdout or "") + (r.stderr or ""))[-600:]
            return False, f"{script}: {tail}"
    return True, ""


def write_result(result: dict, report_md: str) -> None:
    RESULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULT_PATH.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (RESULT_PATH.parent / "ai-audit-report.md").write_text(report_md, encoding="utf-8")


def make_report(result: dict, raw: dict, accepted: list, rejected: list) -> str:
    lines = [
        f"# AI audit — {result['date']}",
        "",
        f"- model: `{result.get('model')}`, tokens: {result.get('usage', {}).get('total_tokens', 0)}",
        f"- confidence: **{result.get('confidence')}**",
        f"- proposed: {len(raw.get('changes') or [])}, accepted: {len(accepted)}, applied: {result.get('applied', 0)}",
        f"- mode: **{result.get('mode')}**",
        "",
        f"**Summary:** {raw.get('summary', '')}",
        "",
    ]
    if accepted:
        lines.append("## Изменения")
        lines.append("")
        for c in accepted:
            tgt = f"{c['from']} → {c['to']}" if c["op"] == "move" else c["list"]
            lines.append(f"- `{c['op']}` **{tgt}** `{c['value']}` — {c.get('reason', '')}")
        lines.append("")
    if rejected:
        lines.append("## Отклонено")
        lines.append("")
        lines.extend(f"- {r}" for r in rejected)
        lines.append("")
    return "\n".join(lines) + "\n"


def notify_telegram(text: str) -> None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    thread = os.environ.get("TELEGRAM_THREAD_ID", "").strip()
    if not token or not chat:
        return
    try:
        payload = {"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True}
        if thread:
            payload["message_thread_id"] = int(thread)
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=body,
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=30).read()
    except Exception as exc:  # noqa: BLE001
        print("telegram notify failed:", exc)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    today = time.strftime("%Y-%m-%d", time.gmtime())
    api_key = os.environ.get("DEEPSEEK_API_KEY", "").strip()
    if not api_key:
        print("DEEPSEEK_API_KEY не задан — аудит пропущен")
        write_result({"date": today, "mode": "none", "applied": 0, "confidence": None,
                      "model": None, "usage": {}, "error": "no api key"},
                     f"# AI audit {today}\n\nDEEPSEEK_API_KEY не задан — пропуск.\n")
        return 0

    geosite = {k.lower(): v for k, v in decode_geosite((RELEASE_DIR / "geosite.dat").read_bytes()).items()}
    geoip = {k.lower(): v for k, v in decode_geoip_networks((RELEASE_DIR / "geoip.dat").read_bytes()).items()}
    stats = load_manifest_stats()
    idx = _domain_index(geosite)
    requests = enrich_requests(load_requests(), idx)
    dead = dead_candidates(geosite, [c for c in ALLOWED_GEOSITE if c in geosite], DEAD_SAMPLE_PER_CATEGORY)
    policy = load_yaml("config/policy.yaml")
    gsample = geoip_samples(geoip, GEOIP_SAMPLE_PER_CATEGORY)
    first_ips = [str(ipaddress.ip_network(c, strict=False).network_address)
                 for v in gsample.values() for c in v]
    rdap = probe.probe_ips(first_ips)
    geoip_sample_ev = {
        cat: [{"cidr": c, "rdap": rdap.get(str(ipaddress.ip_network(c, strict=False).network_address), {})}
              for c in cidrs]
        for cat, cidrs in gsample.items()
    }
    extra = {
        "samples": domain_samples(geosite, [c for c in ALLOWED_GEOSITE if c in geosite], SAMPLE_PER_CATEGORY),
        "geoip_samples": geoip_sample_ev,
        "ownership": {"geosite": ownership_order(policy, "geosite"),
                      "geoip": ownership_order(policy, "geoip")},
        "resolved": load_conflicts(),
    }
    payload = build_payload(stats, requests, dead, extra)
    print(f"audit input: categories={len(stats)} requests={len(requests)} "
          f"dead={sum(len(v) for v in dead.values())} "
          f"samples={sum(len(v) for v in extra['samples'].values())} "
          f"geoip_samples={sum(len(v) for v in extra['geoip_samples'].values())}")

    prompt = PROMPT_PATH.read_text(encoding="utf-8")
    try:
        raw, usage = call_model(prompt, payload, api_key)
    except Exception as exc:  # noqa: BLE001
        print("deepseek call failed:", exc)
        write_result({"date": today, "mode": "none", "applied": 0, "confidence": None,
                      "model": MODEL, "usage": {}, "error": str(exc)},
                     f"# AI audit {today}\n\nОшибка вызова DeepSeek: `{exc}`\n")
        return 1

    total_tokens = int(usage.get("total_tokens", 0) or 0)
    print(f"model={MODEL} usage={json.dumps(usage)}")

    confidence = str(raw.get("confidence", "medium")).lower()
    if confidence not in ("high", "medium", "low"):
        confidence = "medium"
    accepted, rejected, large = validate_changes(raw, stats)

    guard = total_tokens > MAX_TOKENS_TOTAL
    if guard:
        print(f"token guard: {total_tokens} > {MAX_TOKENS_TOTAL} — правки не применяем")

    applied = 0
    error = None
    mode = "none"

    if accepted and confidence != "low" and not guard and not args.dry_run:
        backup = OVERRIDES_PATH.read_text(encoding="utf-8")
        apply_changes(accepted, confidence)
        ok, err = rebuild_ok()
        if ok:
            applied = len(accepted)
            mode = "pr" if large else "commit"
        else:
            OVERRIDES_PATH.write_text(backup, encoding="utf-8")
            error = err[:1000]
            print("rebuild failed — откат:", error[:500])

    result = {"date": today, "model": MODEL, "usage": usage, "confidence": confidence,
              "proposed": len(raw.get("changes") or []), "accepted": len(accepted),
              "applied": applied, "mode": mode, "large": large, "error": error,
              "summary": str(raw.get("summary", ""))[:1000]}
    report = make_report(result, raw, accepted, rejected)
    write_result(result, report)
    print(report)

    emoji = "✅" if applied else "ℹ️"
    notify_telegram(f"{emoji} AI audit {today}: applied={applied}, accepted={len(accepted)}, "
                    f"confidence={confidence}, mode={mode}\n{result['summary']}")
    return 0 if not error else 1


if __name__ == "__main__":
    sys.exit(main())

