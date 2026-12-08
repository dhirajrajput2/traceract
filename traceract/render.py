"""Terminal output. Sirf display -- koi network/logic yaha nahi."""
from __future__ import annotations

from rich.console import Console
from rich.markup import escape

from .models import LayerResult, Target

console = Console(highlight=False)


def render_target(target: Target) -> None:
    console.print(f"[bold]TARGET[/bold]  {escape(target.url)}")
    if target.unicode_host:
        console.print(f"        host {escape(target.unicode_host)} -> punycode {escape(target.host)}")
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
        lines.append(f"handshake    {d['handshake_ms']} ms   via {d['ip']}   sni {d['sni_sent']}")
    cert = d.get("cert")
    if cert:
        lines.append(f"subject      {cert['subject_cn']}")
        lines.append(f"issuer       {cert['issuer_cn']} ({cert['issuer_org']})" + ("   [self-issued]" if cert["self_issued"] else ""))
        sans = cert["san_dns"] + cert["san_ip"]
        shown = ", ".join(sans[:6]) + (f" (+{len(sans) - 6} more)" if len(sans) > 6 else "")
        lines.append(f"SAN          {shown or '(none)'}   matches host: {'yes' if cert['san_matches_host'] else 'NO'}")
        lines.append(f"validity     {cert['not_before'][:10]} -> {cert['not_after'][:10]}   ({cert['days_left']} days left)")
        lines.append(f"key          {cert['key_type']} {cert['key_bits']}   sig {cert['signature_algorithm']}")
    if d.get("verified") is True:
        lines.append("verified     yes (trusted by this machine's CA store)")
    elif d.get("verified") is False:
        lines.append("verified     NO: " + d["verify_error"]["message"])
    elif d.get("verify_error"):
        lines.append("verified     ? " + d["verify_error"]["message"])
    return lines


_FORMATTERS = {"dns": _dns_lines, "tcp": _tcp_lines, "tls": _tls_lines}


def _default_lines(r: LayerResult) -> list[str]:
    return [f"{k}: {v}" for k, v in r.data.items()]


def render_result(r: LayerResult) -> None:
    label = r.layer.upper()
    if r.ok:
        console.print(f"[bold green]OK  [/bold green] [bold]{label:<5}[/bold] {r.duration_ms:>8.1f} ms")
    else:
        console.print(
            f"[bold red]FAIL[/bold red] [bold]{label:<5}[/bold] {r.duration_ms:>8.1f} ms  "
            f"[red]{escape(r.error or 'unknown error')}[/red]"
        )
    for line in _FORMATTERS.get(r.layer, _default_lines)(r):
        console.print("           " + escape(line))
    console.print()
