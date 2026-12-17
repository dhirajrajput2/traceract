"""Simple, samajhne layak output: live "request ka safar" animation + plain-English summary.

Do hisse alag hain taaki test ho sake:
  * pure functions (koi terminal nahi chahiye): fmt_time, explain_layer, doing_now, track_text, in_front_rows, first_sentence
  * rendering (rich): LiveTrace (animation), render_in_front, result_box

Animation ka tareeka: rich ka Live apne refresh thread se LiveTrace.__rich__ ko bar-bar bulata hai, aur har baar
frame 'abhi ke time' se banta hai. Isliye network call ke dauraan (jab main thread atka hota hai) bhi packet chalta rehta hai.
"""
from __future__ import annotations

import os
import time

from rich.console import Group
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import Evidence, LayerResult, Target
from .sanitize import sanitize_text
from .target import DEFAULT_PORTS

LAYERS = ["dns", "tcp", "tls", "http"]
NODES = ["YOU", "DNS", "TCP", "TLS", "HTTP", "SITE"]
SEG = 8                       # ek segment kitne characters ka
SPINNER = "|/-\\"
UNICODE = {"done": "─", "todo": "·", "packet": "●", "fail": "X"}
ASCII = {"done": "=", "todo": ".", "packet": "o", "fail": "X"}   # purane Windows console ke liye

STYLE = {"ok": "green", "skipped": "green", "running": "yellow", "fail": "red", "pending": "dim"}
RANK = {"high": 3, "medium": 2, "low": 1}
CONF_WORDS = {"high": "sure", "medium": "likely", "low": "guess"}
CONF_STYLE = {"high": "bold green", "medium": "yellow", "low": "red"}
SURE_PHRASES = {"high": "sure", "medium": "likely (probable, not proven)",
                "low": "only a guess (other causes look the same from here)"}
ROLE_WORDS = {
    "cdn": "CDN", "waf": "web firewall", "reverse-proxy": "reverse proxy", "load-balancer": "load balancer",
    "dns-provider": "hosts the DNS", "firewall": "network firewall (a guess)", "origin": "origin server",
}


def glyphs_for(console) -> dict:
    """Unicode box/dot glyphs; purane conhost ya TRACERACT_ASCII=1 pe plain ASCII."""
    if os.environ.get("TRACERACT_ASCII") or getattr(console, "legacy_windows", False):
        return ASCII
    return UNICODE


# ----------------------------------------------------------------------------- pure helpers

def fmt_time(ms: float) -> str:
    if ms >= 1000:
        return f"{ms / 1000:.1f} s"
    return f"{ms:.0f} ms" if ms >= 10 else f"{ms:.1f} ms"


def pretty_url(t: Target) -> str:
    port = "" if t.port == DEFAULT_PORTS[t.scheme] else f":{t.port}"
    return f"{t.scheme}://{t.authority}{port}{t.path}" + (f"?{t.query}" if t.query else "")


def first_sentence(text: str, limit: int = 230) -> str:
    text = " ".join((text or "").split())
    cut = text.find(". ")
    out = text if cut == -1 else text[: cut + 1]
    return out if len(out) <= limit else out[: limit - 3] + "..."


def doing_now(layer: str, target: Target) -> str:
    return {
        "dns": f"looking up {target.host}",
        "tcp": f"opening a connection to port {target.port}",
        "tls": f"secure handshake with {target.host}",
        "http": f"asking for {target.path or '/'} and following redirects",
    }[layer]


def explain_layer(r: LayerResult, target: Target) -> str:
    """Ek layer ka nateeja, ek line, simple English mein. Failure pe layer ka apna error text."""
    d = r.data or {}
    if not r.ok:
        return r.error or f"{r.layer} failed"
    if r.layer == "dns":
        if d.get("skipped"):
            return "already an IP address, no lookup needed"
        addrs = d.get("addresses", [])
        n = len(addrs)
        first = addrs[0]["ip"] if addrs else "?"
        text = f"{n} address{'es' if n != 1 else ''} found ({first}" + (f" and {n - 1} more)" if n > 1 else ")")
        if d.get("cname_chain"):
            text += f"; {target.host} is an alias of {d.get('canonical_name')}"
        return text
    if r.layer == "tcp":
        attempts = d.get("attempts", [])
        text = f"connected to {d.get('connected_ip')}:{d.get('port', target.port)}"
        if len(attempts) > 1:
            text += f" ({sum(1 for a in attempts if a.get('ok'))} of {len(attempts)} addresses reachable)"
        return text
    if r.layer == "tls":
        if d.get("skipped"):
            return "plain http: nothing is encrypted"
        cert = d.get("cert") or {}
        text = d.get("tls_version") or "TLS"
        if cert.get("subject_cn"):
            text += f", certificate for {cert['subject_cn']}"
            issuer = cert.get("issuer_org") or cert.get("issuer_cn")
            if issuer:
                text += f" from {issuer}"
        if cert.get("days_left") is not None:
            text += f", {cert['days_left']} days left"
        return text
    if r.layer == "http":
        hops = d.get("hops", [])
        codes = [str(h["status"]) for h in hops if h.get("status") is not None]
        if not codes:
            return "got a response"
        reason = (hops[-1].get("reason") or "").strip()
        codes[-1] = f"{codes[-1]} {reason}".strip()
        text = " -> ".join(codes)
        if len(hops) > 1 and d.get("final_url"):
            text += f"  at {d['final_url']}"
        return text
    return "ok"


def _segment(state: str, phase: float, g: dict) -> Text:
    if state in ("ok", "skipped"):
        return Text(g["done"] * SEG, style="green")
    if state == "running":
        pos = int(phase * 10) % SEG                      # packet 10 qadam/second aage badhta hai
        s = Text()
        s.append(g["done"] * pos, style="yellow")
        s.append(g["packet"], style="bold yellow")
        s.append(g["todo"] * (SEG - pos - 1), style="dim")
        return s
    if state == "fail":
        k = SEG // 2
        s = Text()
        s.append(g["done"] * k, style="red")
        s.append(g["fail"], style="bold red")
        s.append(g["todo"] * (SEG - k - 1), style="dim red")
        return s
    return Text(g["todo"] * SEG, style="dim")


def track_text(states: dict, phase: float, g: dict) -> Text:
    """YOU ──── DNS ──── TCP ●··· TLS ···· HTTP ···· SITE. Ek packet jo layers se guzarta hai."""
    seq = [states.get(layer, "pending") for layer in LAYERS]
    all_ok = all(s in ("ok", "skipped") for s in seq)
    t = Text()
    for i, node in enumerate(NODES):
        if i == 0:
            ns = "ok"
        elif i <= len(LAYERS):
            ns = seq[i - 1]                              # node tab 'pahuncha' jab uski layer pass ho
        else:
            ns = "ok" if all_ok else "pending"
        t.append(node, style="dim" if ns == "pending" else f"bold {STYLE[ns]}")
        if i < len(NODES) - 1:
            seg = seq[i] if i < len(LAYERS) else ("ok" if all_ok else "pending")
            t.append(" ")
            t.append_text(_segment(seg, phase, g))
            t.append(" ")
    return t


ROLE_ORDER = ["cdn", "waf", "load-balancer", "reverse-proxy", "origin", "firewall", "dns-provider"]


def in_front_rows(evidence: list[Evidence]) -> list[dict]:
    """Evidence ko component-wise simple rows mein. Confidence kabhi badhti nahi.

    Table 'raaste mein kaun hai' ka hai, isliye component ki confidence aur 'why' traffic ke raaste ke roles
    (cdn, waf, proxy...) se aate hain. DNS host hona alag baat hai: wo sirf tab base banta hai jab koi aur role ho hi nahi.
    """
    by: dict[str, list[Evidence]] = {}
    for e in evidence:
        by.setdefault(e.component, []).append(e)
    rows = []
    for comp, evs in by.items():
        role_conf: dict[str, str] = {}                      # har role ki apni best confidence
        for e in evs:
            if RANK[e.confidence] > RANK.get(role_conf.get(e.role), 0):
                role_conf[e.role] = e.confidence
        basis = [r for r in role_conf if r != "dns-provider"] or ["dns-provider"]
        top = max(RANK[role_conf[r]] for r in basis)
        conf = next(c for c, rk in RANK.items() if rk == top)
        best = max((e for e in evs if e.role in basis), key=lambda e: (RANK[e.confidence], e.seen == "live"))
        roles = []
        for r in sorted(role_conf, key=lambda r: ROLE_ORDER.index(r) if r in ROLE_ORDER else len(ROLE_ORDER)):
            word = ROLE_WORDS.get(r, r)
            # kamzor role 'sure' nahi lagna chahiye: "CDN, web firewall (likely)"
            roles.append(word if RANK[role_conf[r]] >= top else f"{word} ({CONF_WORDS[role_conf[r]]})")
        why = sanitize_text(f"{best.signal} = {best.raw}")
        rows.append({
            "component": sanitize_text(comp),
            "what": sanitize_text(", ".join(roles)),
            "confidence": conf,
            "sure": CONF_WORDS[conf],
            "why": why if len(why) <= 58 else why[:55] + "...",
            "unverified": best.seen != "live",              # strongest signal wala rule asli site pe dekha nahi gaya
        })
    return sorted(rows, key=lambda r: (-RANK[r["confidence"]], r["component"]))


# ----------------------------------------------------------------------------- live animation

class LiveTrace:
    """Pipeline ki live state. Rich ka Live isse ~12 fps pe render karta hai (network ke dauraan bhi)."""

    def __init__(self, target: Target, g: dict | None = None, clock=time.monotonic):
        self.target, self.g, self.clock = target, g or UNICODE, clock
        self.t0 = clock()
        self.t_end: float | None = None
        self.state = {name: "pending" for name in LAYERS}    # keys pehle se hain: refresh thread safe
        self.started: dict[str, float] = {}
        self.results: dict[str, LayerResult] = {}

    def start(self, name: str) -> None:
        self.started[name] = self.clock()
        self.state[name] = "running"

    def finish(self, r: LayerResult) -> None:
        self.results[r.layer] = r
        skipped = r.ok and (r.data or {}).get("skipped")
        self.state[r.layer] = "skipped" if skipped else ("ok" if r.ok else "fail")

    def finalize(self) -> None:
        self.t_end = self.clock()

    def elapsed_ms(self) -> float:
        """Header aur RESULT box dono yahi ek number dikhate hain (pehle header wall-clock tha, box layers ka jod)."""
        return ((self.t_end or self.clock()) - self.t0) * 1000

    # ---- rendering
    def __rich__(self):
        now = self.clock()
        return Group(self._header(now), Text(""), track_text(dict(self.state), now - self.t0, self.g),
                     Text(""), self._rows(now))

    def _header(self, now: float) -> Text:
        elapsed = self.elapsed_ms()
        return Text.assemble(("Tracing ", "bold"), (sanitize_text(pretty_url(self.target)), "bold cyan"),
                             (f"   {fmt_time(elapsed)}", "dim"))

    def _rows(self, now: float) -> Table:
        grid = Table.grid(padding=(0, 2), expand=True)
        grid.add_column(width=4, no_wrap=True)
        grid.add_column(width=7, no_wrap=True)
        grid.add_column(width=8, justify="right", no_wrap=True)
        grid.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        for name in LAYERS:
            st = self.state[name]
            label = Text(name.upper(), style="bold")
            if st == "pending":
                grid.add_row(label, Text("not run" if self.t_end else "waiting", "dim"), "", "")
            elif st == "running":
                spin = SPINNER[int(now * 10) % len(SPINNER)]
                grid.add_row(label, Text(f"{spin} ...", "bold yellow"),
                             Text(fmt_time((now - self.started[name]) * 1000), "yellow"),
                             Text(sanitize_text(doing_now(name, self.target)), "yellow"))
            else:
                r = self.results[name]
                word, style = {"ok": ("OK", "bold green"), "skipped": ("SKIP", "dim"), "fail": ("FAIL", "bold red")}[st]
                grid.add_row(label, Text(word, style), fmt_time(r.duration_ms),
                             Text(sanitize_text(explain_layer(r, self.target)), "red" if st == "fail" else ""))
        return grid


# ----------------------------------------------------------------------------- summary blocks

def render_in_front(console, evidence: list[Evidence], path_text: str | None, http_ran: bool) -> None:
    rows = in_front_rows(evidence)
    if not rows and not http_ran:
        return                                    # request HTTP tak pahunchi hi nahi: dikhane ko kuch nahi
    console.print("[bold]IN FRONT OF THE SITE[/bold]  [dim](what else answers on the way)[/dim]")
    if not rows:
        console.print("  Nothing recognised. [dim]That does NOT mean nothing is there: a proxy can hide its headers.[/dim]")
    else:
        grid = Table.grid(padding=(0, 2))
        for _ in range(4):
            grid.add_column(no_wrap=True, overflow="ellipsis")
        for r in rows:
            mark = "*" if r["unverified"] else ""
            grid.add_row(Text("  " + sanitize_text(r["component"]), style="bold"), sanitize_text(r["what"]),
                         Text(r["sure"] + mark, style=CONF_STYLE[r["confidence"]]),
                         Text(sanitize_text(r["why"]), style="dim"))
        console.print(grid)
        if any(r["unverified"] for r in rows):
            console.print("  [dim]* found by a rule that has not been seen on a real site yet[/dim]")
    if path_text:
        console.print(f"  [dim]path:[/dim] {escape(sanitize_text(path_text))}")
    console.print()


def _list_attr(obj, name: str) -> list:
    """Stage 16 fields; Mock/legacy verdict pe safely khali list."""
    value = getattr(obj, name, None)
    return value if isinstance(value, list) else []


def _render_checks(lines: list[Text], steps: list, checks: list) -> None:
    """Checks (read-only): Stage 16 command steps, fallback to old string checks."""
    cmd_steps = [s for s in steps if isinstance(s, dict) and s.get("command") and not s.get("label")]
    if not (cmd_steps or checks):
        return
    lines.append(Text("Next steps (read-only, run yourself):", style="bold"))
    if cmd_steps:
        for i, st in enumerate(cmd_steps, 1):
            lines.append(Text(f"  {i}. {sanitize_text(str(st.get('command', '')))}"))
            if st.get("expect"):
                lines.append(Text(f"     expect: {sanitize_text(str(st['expect']))}", style="dim"))
    else:
        for i, step in enumerate(checks, 1):
            lines.append(Text(f"  {i}. {sanitize_text(str(step))}"))


def _render_fix(lines: list[Text], fix_steps: list) -> None:
    """Stage 17 fix steps: changes mark hote hain; cause unknown pe sirf diagnostics."""
    if not fix_steps:
        return
    diag_only = all(isinstance(s, dict) and not s.get("changes_system") for s in fix_steps)
    if diag_only:
        lines.append(Text("Fix steps: none guessed - diagnostic only (read-only):", style="bold"))
    else:
        lines.append(Text("Fix steps (read-only here; only you run them; changes marked):", style="bold"))
    for i, st in enumerate(fix_steps, 1):
        if not isinstance(st, dict):
            lines.append(Text(f"  {i}. {sanitize_text(str(st))}"))
            continue
        marker = "[CHANGES SYSTEM]" if st.get("changes_system") else "[read-only diagnostic]"
        lines.append(Text(f"  {i}. {marker} {sanitize_text(str(st.get('command', '')))}"))
        if st.get("changes"):
            lines.append(Text(f"     changes: {sanitize_text(str(st['changes']))}", style="dim"))
        if st.get("expect"):
            lines.append(Text(f"     expect: {sanitize_text(str(st['expect']))}", style="dim"))
        if st.get("undo"):
            lines.append(Text(f"     undo: {sanitize_text(str(st['undo']))}", style="dim"))


def _render_verify(lines: list[Text], steps: list) -> None:
    for st in steps:
        if not (isinstance(st, dict) and st.get("command") and st.get("label")):
            continue
        lines.append(Text.assemble((f"{sanitize_text(str(st.get('label') or 'Verify:'))} ", "bold"),
                                   (sanitize_text(str(st.get("command", ""))), "")))
        if st.get("expect"):
            lines.append(Text(f"     expect: {sanitize_text(str(st['expect']))}", style="dim"))


def result_box(v, results: list[LayerResult], elapsed_ms: float | None = None) -> Panel:
    """Ek chhota box: kya hua, kitna pakka, agla kadam. Poori detail --details mein."""
    lines: list[Text] = []
    if v.ok:
        total = elapsed_ms if elapsed_ms is not None else sum(r.duration_ms for r in results)
        http = next((r for r in results if r.layer == "http"), None)
        final = ""
        if http and (http.data or {}).get("final_status"):
            h = http.data["hops"][-1]
            final = sanitize_text(f"  final answer: {h['status']} {h.get('reason') or ''}").rstrip()
        lines.append(Text.assemble(("ALL GOOD", "bold green"), (f"{final}   (total {fmt_time(total)})", "")))
        for note in v.notes[:3]:
            lines.append(Text.assemble(("Heads-up: ", "bold yellow"), sanitize_text(note)))
        _render_checks(lines, _list_attr(v, "next_steps"), [])
        _render_fix(lines, _list_attr(v, "fix_steps"))
        _render_verify(lines, _list_attr(v, "next_steps"))
        border = "green"
    else:
        lines.append(Text.assemble(("BROKE AT ", "bold red"), ((v.failed_layer or "?").upper(), "bold red")))
        lines.append(Text(sanitize_text(v.headline), style="bold"))
        sure = SURE_PHRASES.get(v.confidence or "", v.confidence or "?")
        lines.append(Text.assemble(("How sure about the cause: ", ""), (sure, CONF_STYLE.get(v.confidence or "", ""))))
        if v.why:
            lines.append(Text.assemble(("Why: ", "bold"), sanitize_text(first_sentence(v.why))))
        evidence = _list_attr(v, "evidence")
        causes = _list_attr(v, "likely_causes")
        if evidence:
            lines.append(Text("Evidence:", style="bold"))
            for e in evidence[:4]:
                lines.append(Text(f"  - {sanitize_text(str(e))}"))
        if causes:
            lines.append(Text("Likely causes:", style="bold"))
            for c in causes[:3]:
                lines.append(Text(f"  - {sanitize_text(str(c))}"))
        for note in v.notes[:3]:
            lines.append(Text.assemble(("Heads-up: ", "bold yellow"), sanitize_text(note)))
        _render_checks(lines, _list_attr(v, "next_steps"), _list_attr(v, "next_checks"))
        _render_fix(lines, _list_attr(v, "fix_steps"))
        _render_verify(lines, _list_attr(v, "next_steps"))
        border = "red"
    return Panel(Group(*lines), title="RESULT", title_align="left", border_style=border, padding=(0, 1))
