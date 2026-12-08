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


_FORMATTERS = {"dns": _dns_lines, "tcp": _tcp_lines}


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
