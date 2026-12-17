"""Stage 8b: markdown report ("sab noted down"). Pure function: data in, text out."""
from __future__ import annotations

from datetime import datetime, timezone

from .models import Evidence, LayerResult, Target
from .path import LEGEND, build_path, format_path
from .sanitize import sanitize_text
from .verdict import Verdict

LIMITS = [
    "Headers can be stripped or rewritten by a proxy, so *no match* never proves *no CDN/WAF*.",
    "Firewalls are inferred from behaviour (timeouts), never observed directly: always low confidence.",
    "This tool speaks HTTP/1.1 only and identifies itself as `traceract/0.1`; browsers differ (HTTP/2/3, cookies, "
    "fingerprints) and may get different answers.",
    "Each redirect hop opens a new connection; hop timings include connect (and TLS) again.",
    "Per-layer times are wall-clock inside the layer; `--timeout` is one cooperative budget per layer shared by all "
    "its operations. The first TLS context load, DNS resolver construction and an uninterruptible `getaddrinfo` are "
    "outside it, so a run is not strictly bounded to 4x the timeout.",
    "Browser-side effects (cache, HSTS preload, service workers, extensions) are outside what this tool can see.",
]


def _cell(text) -> str:
    return sanitize_text(text, keep_newlines=True).replace("|", "\\|").replace("\n", " ")


def _layer_detail(r: LayerResult) -> str:
    d = r.data or {}
    if not r.ok:
        detail = r.error or ""
        if (r.data or {}).get("public_bundle_ok") is True:
            # C1: yeh failure cert ki nahi, is machine ke trust store ki hai -- table mein bhi dikhe.
            detail += " (chain verifies with the public bundle: this trust store cannot build it)"
        return detail
    if d.get("skipped"):
        return d.get("reason", "skipped")
    if r.layer == "dns":
        parts = [f"{len(d.get('addresses', []))} address(es)"]
        if d.get("cname_chain"):
            parts.append("CNAME " + " -> ".join([d["cname_chain"][0]["name"]] + [c["target"] for c in d["cname_chain"]]))
        return "; ".join(parts)
    if r.layer == "tcp":
        return f"connected to {d.get('connected_ip')} port {d.get('port')}"
    if r.layer == "tls":
        c = d.get("cert") or {}
        return f"{d.get('tls_version')}, issuer {c.get('issuer_cn')}, expires {str(c.get('not_after', ''))[:10]}"
    if r.layer == "http":
        return f"final {d.get('final_status')} after {d.get('redirect_count', 0)} redirect(s)"
    return ""


def to_markdown(target: Target, results: list[LayerResult], evidence: list[Evidence], verdict: Verdict,
                generated: str | None = None, fix_execution: dict | None = None) -> str:
    when = generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    # C6: authority IPv6 ke [] lagata hai. Query jaan-boojh ke heading mein nahi (privacy): JSON mein
    # `target.query` rehta hai, aur hop URLs poore hain.
    heading = f"{target.scheme}://{target.authority}:{target.port}{target.path}"
    out = [f"# traceract report: {sanitize_text(heading)}", "",
           f"Generated {when}.", "", "## Verdict", ""]
    strip = "  ".join(f"{s['layer'].upper()} {s['state']}" + (f" ({s['code']})" if s["code"] else "")
                      for s in verdict.strip)
    out += [f"`{sanitize_text(strip)}`", "",
            f"**{sanitize_text(verdict.headline)}**" +
            (f" (confidence: {verdict.confidence})" if verdict.confidence else ""), ""]
    if verdict.why:
        out += [sanitize_text(verdict.why, keep_newlines=True), ""]
    if verdict.based_on:
        out += ["Based on:"] + [f"- {sanitize_text(b)}" for b in verdict.based_on] + [""]
    if verdict.evidence:
        out += ["Evidence:"] + [f"- {sanitize_text(e)}" for e in verdict.evidence] + [""]
    if verdict.likely_causes:
        out += ["Likely causes:"] + [f"- {sanitize_text(c)}" for c in verdict.likely_causes] + [""]
    if verdict.notes:
        out += ["Notes:"] + [f"- {sanitize_text(n)}" for n in verdict.notes] + [""]
    cmd_steps = [s for s in verdict.next_steps
                 if isinstance(s, dict) and s.get("command") and not s.get("label")]
    verify_steps = [s for s in verdict.next_steps
                    if isinstance(s, dict) and s.get("command") and s.get("label")]
    if cmd_steps or verdict.next_checks:
        out.append("Next steps (read-only, not run by traceract) - checks:")
        if cmd_steps:
            for i, st in enumerate(cmd_steps, 1):
                cmd = sanitize_text(str(st.get("command", "")))
                expect = sanitize_text(str(st.get("expect", "")))
                out.append(f"{i}. `{cmd}`" + (f" — expect: {expect}" if expect else ""))
        else:
            out += [f"{i}. {sanitize_text(c)}" for i, c in enumerate(verdict.next_checks, 1)]
        out.append("")
    fix_steps = verdict.fix_steps
    if fix_steps:
        diag_only = all(isinstance(s, dict) and not s.get("changes_system") for s in fix_steps)
        out.append("Fix steps (none guessed - diagnostic only, read-only):" if diag_only
                   else "Fix steps (read-only; traceract never runs them; changes marked):")
        for i, st in enumerate(fix_steps, 1):
            if not isinstance(st, dict):
                out.append(f"{i}. {sanitize_text(str(st))}")
                continue
            marker = "CHANGES SYSTEM" if st.get("changes_system") else "read-only diagnostic"
            cmd = sanitize_text(str(st.get("command", "")))
            out.append(f"{i}. **[{marker}]** `{cmd}`")
            if st.get("changes"):
                out.append(f"   - changes: {sanitize_text(str(st['changes']))}")
            if st.get("expect"):
                out.append(f"   - expect: {sanitize_text(str(st['expect']))}")
            if st.get("undo"):
                out.append(f"   - undo: {sanitize_text(str(st['undo']))}")
        out.append("")
    for st in verify_steps:
        label = sanitize_text(str(st.get("label") or "Verify:"))
        cmd = sanitize_text(str(st.get("command", "")))
        expect = sanitize_text(str(st.get("expect", "")))
        out.append(f"{label} `{cmd}`" + (f" — expect: {expect}" if expect else ""))
    if verify_steps:
        out.append("")
    if fix_execution is not None:
        actions = fix_execution.get("actions") or []
        out += ["## Fix execution", "",
                f"Result: {'fixed' if fix_execution.get('fixed') else 'not fixed'}", ""]
        if fix_execution.get("before"):
            out.append(f"- before: {sanitize_text(str(fix_execution['before']))}")
        if fix_execution.get("after"):
            out.append(f"- after: {sanitize_text(str(fix_execution['after']))}")
        out.append("")
        if actions:
            out.append("Executed actions:")
            for i, act in enumerate(actions, 1):
                if not isinstance(act, dict):
                    continue
                cmd = sanitize_text(str(act.get("command", "")))
                out.append(f"{i}. `{cmd}` — exit code {act.get('exit_code')}")
        else:
            out.append("No fix actions were executed.")
        out.append("")

    out += ["## Path", "", f"`{sanitize_text(format_path(build_path(results, evidence)))}`", "",
            f"_{sanitize_text(LEGEND)}_", "",
            "## Layers", "", "| layer | result | time (ms) | details |", "|---|---|---|---|"]
    for r in results:
        out.append(f"| {r.layer} | {'ok' if r.ok else 'FAIL'} | {r.duration_ms:.1f} | {_cell(_layer_detail(r))} |")
    out.append("")

    out += ["## Evidence", ""]
    if evidence:
        out += ["| confidence | component | role | layer | signal | value | rule seen |", "|---|---|---|---|---|---|---|"]
        out += [f"| {e.confidence} | {_cell(e.component)} | {e.role} | {e.layer} | {_cell(e.signal)} | {_cell(e.raw)} "
                f"| {e.seen or '?'} |" for e in evidence]
        low = [e for e in evidence if e.confidence == "low" and e.note]
        if low:
            out += [""] + [f"- Guess only ({_cell(e.component)}): {_cell(e.note)}" for e in low]
    else:
        out.append("No known CDN/WAF/proxy signature matched (this does not mean none exists).")
    out.append("")

    http = next((r for r in results if r.layer == "http"), None)
    if http and http.data.get("hops"):
        out += ["## HTTP hops", ""]
        for i, h in enumerate(http.data["hops"], 1):
            if "error" in h:
                out.append(f"{i}. `{sanitize_text(h['url'])}`: FAILED {sanitize_text(h['error'])}: "
                           f"{sanitize_text(h['message'])}")
                continue
            out.append(f"{i}. **{h['status']} {sanitize_text(h.get('reason', ''))}** "
                       f"`{sanitize_text(h['url'])}` (connect {h.get('connect_ms', '?')} ms, "
                       f"ttfb {h.get('ttfb_ms', '?')} ms, via {sanitize_text(h.get('ip', '?'))})")
            for k, v in h.get("headers", []):
                if k.lower() in ("server", "via", "location", "content-type", "cf-ray", "x-cache", "x-served-by",
                                 "cf-cache-status", "x-amz-cf-pop", "alt-svc"):
                    out.append(f"    - `{sanitize_text(k)}: {sanitize_text(v[:120])}`")
            if h.get("cookies"):
                out.append("    - cookies: " + ", ".join(
                    f"`{sanitize_text(c['name'])}`" +
                    (f" ({sanitize_text(','.join(c['flags']))})" if c["flags"] else "") for c in h["cookies"]))
            if h.get("body_note"):
                out.append(f"    - body: {sanitize_text(h['body_note'])}")
        out.append("")

    out += ["## Limits", ""] + [f"- {x}" for x in LIMITS] + ["",
            "_Cookie values are never stored. Redirect URLs are kept as-is and may contain tokens in their query "
            "strings: review before sharing this file._", ""]
    return "\n".join(out)
