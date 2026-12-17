"""Stage 5: detection engine. LayerResults + YAML signatures -> Evidence list.

Rules:
  * Signatures YAML mein hain, code mein hardcode NAHI. Naya CDN/WAF = ek nayi .yaml file.
  * Har Evidence mein confidence hai. Engine kabhi confidence badhata nahi: component ki confidence =
    uske sabse mazboot single signal ki. Corroborating signals ki ginti alag dikhti hai.
  * Kuch match nahi hua == "kuch nahi hai" NAHI. Headers strip ho sakte hain.

Signature file format:
    component: cloudflare          # naam
    role: cdn                      # default role (rule override kar sakta hai)
    rules:
      - source: http.header        # dns.nameserver | dns.cname | tls.issuer | tls.san
        name: cf-ray               #   | tcp.failure | http.header | http.cookie | http.body
        regex: '^cloudflare$'      # (optional) value pe re.search; na ho toh sirf "maujood hai"
        confidence: high           # high | medium | low
        seen: live                 # live = asli site ke response mein dekha | docs = docs/yaad se, abhi dekha nahi
        role: waf                  # (optional) is rule ke liye role override
        note: "..."                # (optional) kyun, aur limits
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

from ..models import Evidence, LayerResult

SIGNATURE_DIR = Path(__file__).parent / "signatures"
SOURCES = {"dns.nameserver", "dns.cname", "tcp.failure", "tls.issuer", "tls.san", "http.header", "http.cookie",
           "http.body"}
CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
ROLES = {"cdn", "waf", "reverse-proxy", "load-balancer", "firewall", "origin", "dns-provider"}
SEEN = {"live", "docs"}


class SignatureError(Exception):
    """Signature file kharab hai. Message mein file ka naam hota hai."""


def _check_rule(rule: dict, where: str) -> dict:
    if not isinstance(rule, dict):
        raise SignatureError(f"{where}: rule must be a mapping")
    source = rule.get("source")
    if not isinstance(source, str) or source not in SOURCES:
        raise SignatureError(f"{where}: unknown source {source!r} (allowed: {sorted(SOURCES)})")
    confidence = rule.get("confidence")
    if not isinstance(confidence, str) or confidence not in CONFIDENCE_RANK:
        raise SignatureError(f"{where}: confidence must be high/medium/low, got {confidence!r}")
    seen = rule.get("seen")
    if not isinstance(seen, str) or seen not in SEEN:
        raise SignatureError(f"{where}: 'seen' must be live or docs, got {seen!r}")
    if "role" in rule and (not isinstance(rule["role"], str) or rule["role"] not in ROLES):
        raise SignatureError(f"{where}: unknown role {rule['role']!r}")
    # C5: YAML list/int yahan aaya toh `re.compile`/matching TypeError deta tha, CLI ke haath mein traceback.
    for field in ("name", "regex"):
        if field in rule and not isinstance(rule[field], str):
            raise SignatureError(f"{where}: '{field}' must be a string, got {rule[field]!r}")
    if source in ("http.header", "http.cookie") and not rule.get("name"):
        raise SignatureError(f"{where}: {source} rule needs 'name'")
    if source == "http.body" and not rule.get("regex"):
        # regex ke bina match ka matlab hi nahi; pehle yeh engine.py ke `_signal` mein KeyError banta tha.
        raise SignatureError(f"{where}: http.body rule needs 'regex'")
    compiled = dict(rule)
    try:
        compiled["_name_re"] = re.compile(rule["name"], re.I) if rule.get("name") else None
        compiled["_regex_re"] = re.compile(rule["regex"], re.I) if rule.get("regex") else None
    except re.error as exc:
        raise SignatureError(f"{where}: bad regex ({exc})") from None
    return compiled


@lru_cache(maxsize=16)
def _load_signatures(directory: str) -> list[dict]:
    path_dir = Path(directory)
    files = sorted(path_dir.glob("*.yaml"))
    if not files:
        # Installed package mein package-data chhoot gaya ho toh yahi hota hai: "koi CDN nahi mila" jaisa jhoot nahi
        raise SignatureError(f"no signature files (*.yaml) found in {path_dir}")
    sigs = []
    for path in files:
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except UnicodeDecodeError as exc:
            # C5: UTF-8 ke bahar bytes pe pehle UnicodeDecodeError traceback banta tha, SignatureError nahi.
            raise SignatureError(f"{path.name}: not valid UTF-8 ({exc.reason} at byte {exc.start})") from None
        except yaml.YAMLError as exc:
            raise SignatureError(f"{path.name}: invalid YAML ({exc})") from None
        if not isinstance(doc, dict):
            raise SignatureError(f"{path.name}: YAML must be a mapping with 'component' and 'rules'")
        component = doc.get("component")
        if not isinstance(component, str) or not component.strip():
            raise SignatureError(f"{path.name}: 'component' must be a non-empty string, got {component!r}")
        rules_doc = doc.get("rules")
        if not isinstance(rules_doc, list) or not rules_doc:
            raise SignatureError(f"{path.name}: needs 'component' and a non-empty 'rules' list")
        role = doc.get("role", "origin")
        if not isinstance(role, str) or role not in ROLES:
            raise SignatureError(f"{path.name}: unknown role {role!r}")
        rules = [_check_rule(r, f"{path.name} rule {i + 1}") for i, r in enumerate(rules_doc)]
        sigs.append({"component": component, "role": role, "rules": rules, "file": path.name})
    return sigs


def load_signatures(directory: Path | str | None = None) -> list[dict]:
    directory = Path(directory) if directory else SIGNATURE_DIR
    return _load_signatures(str(directory))


def _observations(results: list[LayerResult]):
    """(source, hop, layer, key, value) -- har wo cheez jo kisi signature se match ho sakti hai."""
    for r in results:
        d = r.data or {}
        if r.layer == "dns":
            for ns in d.get("nameservers", []):
                yield "dns.nameserver", None, "dns", "", ns
            for c in d.get("cname_chain", []):
                yield "dns.cname", None, "dns", c.get("name", ""), c.get("target", "")
        elif r.layer == "tcp":
            for a in d.get("attempts", []):
                if not a.get("ok") and a.get("kind"):
                    yield "tcp.failure", None, "tcp", a.get("ip", ""), a["kind"]
        elif r.layer == "tls":
            cert = d.get("cert") or {}
            for v in (cert.get("issuer_cn"), cert.get("issuer_org")):
                if v:
                    yield "tls.issuer", None, "tls", "", v
            for s in cert.get("san_dns", []):
                yield "tls.san", None, "tls", "", s
        elif r.layer == "http":
            for i, hop in enumerate(d.get("hops", []), 1):
                if "headers" not in hop:      # fail hua hop: headers nahi hain
                    continue
                for k, v in hop["headers"]:
                    yield "http.header", i, "http", k, v
                for c in hop.get("cookies", []):
                    yield "http.cookie", i, "http", c["name"], c.get("raw", "")
                if hop.get("body_snippet"):
                    yield "http.body", i, "http", "", hop["body_snippet"]


def _signal(rule: dict, key: str, value: str) -> str:
    src = rule["source"]
    if src == "dns.nameserver":
        return "NS (nameserver)"
    if src == "dns.cname":
        return "CNAME target"
    if src == "tcp.failure":
        return "TCP failure"
    if src == "tls.issuer":
        return "cert issuer"
    if src == "tls.san":
        return "cert SAN"
    if src == "http.header":
        return f"header {key.lower()}"
    if src == "http.cookie":
        return f"cookie {key}"
    return f"body matches /{rule['regex']}/"


def detect(results: list[LayerResult], signatures: list[dict] | None = None) -> list[Evidence]:
    sigs = load_signatures() if signatures is None else signatures
    obs = list(_observations(results))
    found = []
    for sig in sigs:
        for idx, rule in enumerate(sig["rules"]):
            hits = []   # (hop, layer, key, value, matched_text)
            for source, hop, layer, key, value in obs:
                if source != rule["source"]:
                    continue
                if rule["_name_re"] and not rule["_name_re"].fullmatch(key):
                    continue
                m = None
                if rule["_regex_re"]:
                    m = rule["_regex_re"].search(value)
                    if not m:
                        continue
                hits.append((hop, layer, key, value, m.group(0) if m else value))
            if not hits:
                continue
            hop, layer, key, value, matched = hits[0]
            signal = _signal(rule, key, value)
            hops = sorted({h[0] for h in hits if h[0] is not None})
            if hops:
                signal += f" (hop {hops[0]})" if len(hops) == 1 else f" (hops {','.join(map(str, hops))})"
            raw = (matched if rule["source"] == "http.body" else value)[:100]
            if rule["source"] == "http.cookie":
                raw = "(value hidden)"
            more = len({h[3] for h in hits}) - 1 if layer == "dns" else 0
            if more > 0:
                raw += f"  (+{more} more)"
            if layer == "tcp":   # value sabka same hota hai (TIMEOUT), isliye IPs ginte hain
                n = len({h[2] for h in hits})
                raw = f"{value} on {n} IP{'s' if n != 1 else ''}"
            found.append(Evidence(component=sig["component"], role=rule.get("role", sig["role"]),
                                  layer=layer, signal=signal, confidence=rule["confidence"], raw=raw,
                                  note=rule.get("note", ""), seen=rule.get("seen", "")))
    found.sort(key=lambda e: (-CONFIDENCE_RANK[e.confidence], e.component, e.layer, e.signal))
    return found


def summarize(evidence: list[Evidence]) -> list[dict]:
    """Component-wise: sabse mazboot confidence, kitne signals, kaunse roles. Confidence badhai NAHI jati."""
    out: dict[str, dict] = {}
    for e in evidence:
        s = out.setdefault(e.component, {"component": e.component, "confidence": e.confidence,
                                         "signals": 0, "roles": [], "layers": [], "role_confidence": {}})
        s["signals"] += 1
        # har role ki apni confidence: component 'high' hai toh uska har role high nahi ho jaata
        have = s["role_confidence"].get(e.role)
        if have is None or CONFIDENCE_RANK[e.confidence] > CONFIDENCE_RANK[have]:
            s["role_confidence"][e.role] = e.confidence
        if CONFIDENCE_RANK[e.confidence] > CONFIDENCE_RANK[s["confidence"]]:
            s["confidence"] = e.confidence
        if e.role not in s["roles"]:
            s["roles"].append(e.role)
        if e.layer not in s["layers"]:
            s["layers"].append(e.layer)
    return sorted(out.values(), key=lambda s: (-CONFIDENCE_RANK[s["confidence"]], s["component"]))
