"""Terminal output. Sirf display -- koi network/logic yaha nahi."""
from __future__ import annotations

from rich.console import Console
from rich.markup import escape

from .models import LayerResult, Target
from .sanitize import sanitize_text

console = Console(highlight=False)


def render_target(target: Target) -> None:
    console.print(f"[bold]TARGET[/bold]  {escape(sanitize_text(target.url))}")
    if target.unicode_host:
        console.print(f"        host {escape(sanitize_text(target.unicode_host))} -> "
                      f"punycode {escape(sanitize_text(target.host))}")
    console.print()


def _dns_lines(r: LayerResult) -> list[str]:
    d = r.data
    if d.get("skipped"):
        return [d["reason"]]
    lines = []
    if d.get("resolver"):
        lines.append("resolver     " + ", ".join(d["resolver"]))
    for a in d.get("addresses", []):
        lines.append(f"{a['family']}         {a['ip']}")
    chain = d.get("cname_chain", [])
    if chain:
        lines.append("cname        " + " -> ".join([chain[0]["name"]] + [h["target"] for h in chain]))
    if d.get("nameservers"):
        lines.append(f"nameservers  ({d['zone']}) " + ", ".join(d["nameservers"]))
    q = d.get("queries", {})
    timing = "  ".join(f"{k}: {v['ms']} ms" for k, v in q.items() if not v.get("skipped"))
    if timing:
        lines.append("timing       " + timing)
    for w in d.get("warnings", []):
        lines.append("WARNING      " + w)
    return lines


def _tcp_lines(r: LayerResult) -> list[str]:
    d = r.data
    lines = []
    for a in d.get("attempts", []):
        status = "connected" if a["ok"] else f"{a['kind']}  {a['message']}"
        lines.append(f"{a['ip']:<40} {a['ms']:>8.1f} ms  {status}")
    for w in d.get("warnings", []):
        lines.append("WARNING      " + w)
    return lines


def _tls_lines(r: LayerResult) -> list[str]:
    d = r.data
    if d.get("skipped"):
        return [d["reason"]]
    lines = []
    if d.get("tls_version"):
        c = d["cipher"]
        lines.append(f"version      {d['tls_version']}   cipher {c['name']} ({c['bits']} bit)   alpn {d.get('alpn')}")
        sni = d.get("sni_sent") or "none (IP target)"
        lines.append(f"handshake    {d['handshake_ms']} ms   via {d['ip']}   sni {sni}")
    cert = d.get("cert")
    if cert:
        lines.append(f"subject      {cert['subject_cn']}")
        lines.append(f"issuer       {cert['issuer_cn']} ({cert['issuer_org']})" + ("   [self-issued]" if cert["self_issued"] else ""))
        sans = cert["san_dns"] + cert["san_ip"]
        shown = ", ".join(sans[:6]) + (f" (+{len(sans) - 6} more)" if len(sans) > 6 else "")
        lines.append(f"SAN          {shown or '(none)'}   matches host: {'yes' if cert['san_matches_host'] else 'NO'}")
        lines.append(f"validity     {cert['not_before'][:10]} -> {cert['not_after'][:10]}   ({cert['days_left']} days left)")
        lines.append(f"key          {cert['key_type']} {cert['key_bits']}   sig {cert['signature_algorithm']}")
    chain = d.get("chain")
    if chain:
        lines.append("chain        " + " -> ".join(c.get("subject_cn") or "?" for c in chain))
    elif d.get("chain_api") is False:
        lines.append("chain        not available on this Python (chain API needs 3.13+)")
    if d.get("public_bundle_ok") is not None:
        lines.append("public CA    " + ("chain verifies" if d["public_bundle_ok"]
                                        else "also cannot verify this chain"))
    if d.get("verified") is True:
        lines.append("verified     yes (trusted by this machine's CA store)")
    elif d.get("verified") is False:
        lines.append("verified     NO: " + d["verify_error"]["message"])
    elif d.get("verify_error"):
        lines.append("verified     ? " + d["verify_error"]["message"])
    return lines


_INTERESTING = ("server", "via", "x-cache", "cf-ray", "cf-cache-status", "x-served-by", "x-amz-cf-id",
                "x-powered-by", "content-type", "location", "alt-svc")


def _http_lines(r: LayerResult) -> list[str]:
    d = r.data
    lines = []
    for i, h in enumerate(d.get("hops", []), 1):
        if "error" in h:
            lines.append(f"hop {i}  {h['url']}")
            lines.append(f"        FAILED: {h['error']}: {h['message']}")
            continue
        lines.append(f"hop {i}  {h['status']} {h['reason']}   {h['url']}")
        lines.append(f"        connect {h['connect_ms']} ms   ttfb {h['ttfb_ms']} ms   {h['http_version']}   via {h['ip']}")
        seen = {}
        for k, v in h["headers"]:
            if k.lower() in _INTERESTING:
                seen.setdefault(k.lower(), v)
        for k, v in seen.items():
            lines.append(f"        {k}: {v[:90]}")
        for c in h["cookies"]:
            flags = ",".join(c["flags"]) or "no flags"
            lines.append(f"        cookie {c['name']}  ({flags})")
        if h["status"] >= 400 and h.get("body_snippet"):
            snippet = " ".join(h["body_snippet"].split())[:140]
            lines.append(f"        body: {snippet}")
        elif h.get("body_note"):
            lines.append(f"        body: {h['body_note']}")
    for w in d.get("warnings", []):
        lines.append("WARNING      " + w)
    return lines


_FORMATTERS = {"dns": _dns_lines, "tcp": _tcp_lines, "tls": _tls_lines, "http": _http_lines}


def _default_lines(r: LayerResult) -> list[str]:
    return [f"{k}: {v}" for k, v in r.data.items()]


def render_result(r: LayerResult) -> None:
    label = r.layer.upper()
    if r.ok:
        console.print(f"[bold green]OK  [/bold green] [bold]{label:<5}[/bold] {r.duration_ms:>8.1f} ms")
    else:
        console.print(
            f"[bold red]FAIL[/bold red] [bold]{label:<5}[/bold] {r.duration_ms:>8.1f} ms  "
            f"[red]{escape(sanitize_text(r.error or 'unknown error'))}[/red]"
        )
    for line in _FORMATTERS.get(r.layer, _default_lines)(r):
        console.print("           " + escape(sanitize_text(line)))
    console.print()


_CONF_STYLE = {"high": "bold green", "medium": "yellow", "low": "dim"}


def render_evidence(evidence, http_ran: bool = True) -> None:
    """Detection ka output. Confidence hamesha saath dikhta hai: low ko fact ki tarah nahi dikhana."""
    from .detect.engine import summarize
    from .path import role_marker

    if not evidence:
        if http_ran:
            console.print("[bold]EVIDENCE[/bold]  no known CDN/WAF/proxy signature matched.")
            console.print("          (that does NOT mean none exists: a proxy can strip its headers)")
            console.print()
        return
    console.print("[bold]EVIDENCE[/bold]")
    for e in evidence:
        style = _CONF_STYLE.get(e.confidence, "")
        console.print(f" [{style}]{e.confidence:<6}[/{style}] {escape(sanitize_text(e.component)):<11} "
                      f"{escape(sanitize_text(e.role)):<13} {escape(sanitize_text(e.layer)):<5} "
                      f"{escape(sanitize_text(e.signal))} = {escape(sanitize_text(e.raw))}"
                      + (" [dim](rule not yet seen live)[/dim]" if e.seen == "docs" else ""))
        if e.confidence == "low" and e.note:
            console.print(f"          [dim]guess only: {escape(sanitize_text(e.note))}[/dim]")
    console.print()
    for s in summarize(evidence):
        style = _CONF_STYLE.get(s["confidence"], "")
        rc = s.get("role_confidence", {})
        roles = ", ".join(r + role_marker(rc[r], s["confidence"]) if r in rc else r for r in s["roles"])
        console.print(f"[bold]DETECTED[/bold]  {escape(sanitize_text(s['component']))}  "
                      f"([{style}]{s['confidence']}[/{style}], {s['signals']} signal"
                      f"{'s' if s['signals'] != 1 else ''}; roles: {escape(sanitize_text(roles))}; "
                      "? = less sure than the rest)")
    console.print()


def render_verdict(v) -> None:
    """Sabse niche: layer-wise strip + ek line ka verdict + wajah + confidence + agla kadam."""
    cells = []
    for s in v.strip:
        name = s["layer"].upper()
        if s["state"] == "ok":
            cells.append(f"[green]{name} ok[/green]")
        elif s["state"] == "fail":
            cells.append(f"[bold red]{name} FAIL[/bold red]")
        elif s["state"] == "skipped":
            cells.append(f"[dim]{name} skipped[/dim]")
        else:
            cells.append(f"[dim]{name} not run[/dim]")
    console.print("[bold]VERDICT[/bold]   " + "   ".join(cells))
    colour = "green" if v.ok else "red"
    console.print(f"  [bold {colour}]{escape(sanitize_text(v.headline))}[/bold {colour}]" +
                  (f"   [{_CONF_STYLE.get(v.confidence, '')}]confidence: {v.confidence}[/{_CONF_STYLE.get(v.confidence, '')}]"
                   if v.confidence else ""))
    if v.why:
        console.print(f"  {escape(sanitize_text(v.why, keep_newlines=True))}")
    for b in v.based_on:
        console.print(f"  [dim]based on:[/dim] {escape(sanitize_text(b))}")
    evidence = getattr(v, "evidence", None)
    if isinstance(evidence, list) and evidence:
        console.print("  [bold]evidence:[/bold]")
        for e in evidence:
            console.print(f"    - {escape(sanitize_text(str(e)))}")
    causes = getattr(v, "likely_causes", None)
    if isinstance(causes, list) and causes:
        console.print("  [bold]likely causes:[/bold]")
        for c in causes:
            console.print(f"    - {escape(sanitize_text(str(c)))}")
    for n in v.notes:
        console.print(f"  [yellow]note:[/yellow] {escape(sanitize_text(n))}")
    steps = getattr(v, "next_steps", None)
    steps = steps if isinstance(steps, list) else []
    checks = getattr(v, "next_checks", None)
    checks = checks if isinstance(checks, list) else []
    fix_steps = getattr(v, "fix_steps", None)
    fix_steps = fix_steps if isinstance(fix_steps, list) else []
    cmd_steps = [s for s in steps if isinstance(s, dict) and s.get("command") and not s.get("label")]
    verify_steps = [s for s in steps if isinstance(s, dict) and s.get("command") and s.get("label")]
    if cmd_steps or checks:
        console.print("  [bold]next steps (read-only, run yourself):[/bold]")
        if cmd_steps:
            for i, st in enumerate(cmd_steps, 1):
                cmd = sanitize_text(str(st.get("command", "")))
                console.print(f"    {i}. [cyan]{escape(cmd)}[/cyan]")
                if st.get("expect"):
                    console.print(f"       [dim]expect: {escape(sanitize_text(str(st['expect'])))}[/dim]")
        else:
            for i, c in enumerate(checks, 1):
                console.print(f"    {i}. {escape(sanitize_text(str(c)))}")
    if fix_steps:
        diag_only = all(isinstance(s, dict) and not s.get("changes_system") for s in fix_steps)
        heading = ("fix steps: none guessed - diagnostic only (read-only):" if diag_only
                   else "fix steps (read-only here; only you run them; changes marked):")
        console.print(f"  [bold]{heading}[/bold]")
        for i, st in enumerate(fix_steps, 1):
            if not isinstance(st, dict):
                console.print(f"    {i}. {escape(sanitize_text(str(st)))}")
                continue
            marker = "[CHANGES SYSTEM]" if st.get("changes_system") else "[read-only diagnostic]"
            cmd = sanitize_text(str(st.get("command", "")))
            style = "bold yellow" if st.get("changes_system") else "dim"
            console.print(f"    {i}. [{style}]{escape(marker)}[/{style}] [cyan]{escape(cmd)}[/cyan]")
            if st.get("changes"):
                console.print(f"       [dim]changes: {escape(sanitize_text(str(st['changes'])))}[/dim]")
            if st.get("expect"):
                console.print(f"       [dim]expect: {escape(sanitize_text(str(st['expect'])))}[/dim]")
            if st.get("undo"):
                console.print(f"       [dim]undo: {escape(sanitize_text(str(st['undo'])))}[/dim]")
    for st in verify_steps:
        label = sanitize_text(str(st.get("label") or "Verify:"))
        cmd = sanitize_text(str(st.get("command", "")))
        console.print(f"    [bold]{escape(label)}[/bold] [cyan]{escape(cmd)}[/cyan]")
        if st.get("expect"):
            console.print(f"       [dim]expect: {escape(sanitize_text(str(st['expect'])))}[/dim]")
    console.print()


def render_path(nodes) -> None:
    from .path import LEGEND, format_path

    console.print("[bold]PATH[/bold]      " + escape(sanitize_text(format_path(nodes))))
    console.print(f"          [dim]{escape(sanitize_text(LEGEND))}[/dim]")
    console.print()
