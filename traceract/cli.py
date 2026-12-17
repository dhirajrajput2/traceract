"""Entry point: python -m traceract <url>"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from contextlib import nullcontext
from dataclasses import asdict

from rich.live import Live

from . import __version__, fixexec
from .detect.engine import SignatureError, detect
from .layers import tcp_layer, tls_layer
from .pipeline import run_pipeline
from .path import build_path, format_path
from .render import console, render_evidence, render_path, render_result, render_verdict
from .ui import LiveTrace, glyphs_for, render_in_front, result_box
from .report import to_markdown
from .sanitize import sanitize_data, sanitize_text
from .verdict import build_verdict
from .target import TargetError, parse_target

MAX_TIMEOUT = 300.0                    # 5 min per layer: isse zyada ka matlab nahi, aur typo bhi ho sakta hai


def positive_timeout(text: str) -> float:
    """argparse type: finite, 0 < t <= MAX_TIMEOUT. Galat value pe saaf `trace: error: ...` (exit 2).

    Pehle `--timeout -1`/`nan`/`0` pipeline tak pahunch kar traceback deta tha (`socket` ValueError).
    """
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid timeout {text!r}: expected a number of seconds") from None
    if not math.isfinite(value):
        raise argparse.ArgumentTypeError(f"invalid timeout {text!r}: must be a finite number of seconds")
    if value <= 0:
        raise argparse.ArgumentTypeError("timeout must be greater than 0 seconds")
    if value > MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"timeout must be at most {MAX_TIMEOUT:.0f} seconds")
    return value


def readable_file(text: str) -> str:
    """argparse type for --cafile: file maujood, readable aur loadable PEM honi chahiye (exit 2, traceback nahi).

    C1: khali/galat PEM pehle TLS layer ke andar `ssl.SSLError` deta tha aur CLI "this is a bug in
    traceract" bolta tha. Ye user input ki galti hai, isliye yahin saaf `trace: error: ...` (exit 2).
    """
    if not os.path.isfile(text):
        raise argparse.ArgumentTypeError(f"CA bundle not found: {text!r}")
    try:
        tls_layer.check_cafile(text)
    except tls_layer.CAFileError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None
    return text


def host_port(text: str) -> tuple[str, int]:
    """argparse type for --upstream HOST:PORT (IPv6 as [addr]:port)."""
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise argparse.ArgumentTypeError(f"invalid upstream {text!r}: expected HOST:PORT")
        port_text = rest[1:]
    else:
        host, sep, port_text = text.rpartition(":")
        if not sep:
            raise argparse.ArgumentTypeError(f"invalid upstream {text!r}: expected HOST:PORT")
    if not host:
        raise argparse.ArgumentTypeError(f"invalid upstream {text!r}: host is empty")
    try:
        port = int(port_text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid upstream {text!r}: port must be a number") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"invalid upstream {text!r}: port must be between 1 and 65535")
    return host, port


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="trace", description="Trace a request layer by layer.")
    p.add_argument("--version", action="version", version=f"traceract {__version__}")
    p.add_argument("url", nargs="?", help="e.g. https://example.com or example.com:8443/path")
    p.add_argument("--timeout", type=positive_timeout, default=5.0,
                   help=f"per-layer time budget in seconds, 0 < t <= {MAX_TIMEOUT:.0f} (default 5)")
    p.add_argument("--cafile", metavar="FILE", type=readable_file,
                   help="PEM CA bundle for TLS verification (private/enterprise CAs)")
    p.add_argument("--upstream", metavar="HOST:PORT", type=host_port,
                   help="TCP-check this upstream when the trace ends in HTTP 502 (run on the server)")
    p.add_argument("--service", metavar="NAME",
                   help="service name used in printed fix commands instead of <service-name>")
    p.add_argument("--proxy-config", metavar="PATH",
                   help="proxy config path used in printed check/validate/reload commands")
    p.add_argument("--fix", action="store_true",
                   help="opt-in: offer to run supported local fixes (service start/restart, reload Nginx) after y/N")
    p.add_argument("--report", metavar="FILE", help="save the full raw result as JSON")
    p.add_argument("--md", metavar="FILE", help="save a readable markdown report")
    p.add_argument("-d", "--details", action="store_true",
                   help="show every field of every layer (default: short plain-English summary)")
    p.add_argument("--no-anim", action="store_true",
                   help="no live animation (it is switched off automatically when output is not a terminal)")
    p.add_argument("--web", action="store_true",
                   help="serve the local browser UI on 127.0.0.1 (read-only; no URL required)")
    p.add_argument("--port", type=int, default=8765, help="port for --web (default 8765)")
    return p


def _write_output(path: str, text: str, label: str) -> bool:
    """Report file likho; OSError pe traceback nahi, saaf message (exit code 1)."""
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        print(f"trace: error: could not write {label} file {path!r}: {reason}", file=sys.stderr)
        return False
    console.print(f"{label} saved: {path}")
    return True


def _trace_command(argv: list[str] | None) -> str:
    """Stage 16: exact invocation for the final 'Verify:' step."""
    if argv is not None:
        parts = ["trace", *argv]
    else:
        raw = list(sys.argv)
        prog = raw[0].replace("\\", "/")
        if prog.endswith("__main__.py"):
            parts = ["python", "-m", "traceract", *raw[1:]]
        else:
            parts = [os.path.basename(raw[0]), *raw[1:]]
    # C7: userinfo (user:secret@) must never be written to output/reports.
    parts = [re.sub(r"(?i)(https?://)[^/\s@]*@", r"\1", p) for p in parts]
    return " ".join(f'"{p}"' if any(c.isspace() for c in p) else p for p in parts)


def diagnose_payload(url: str, *, timeout: float = 5.0, upstream_spec: tuple[str, int] | None = None,
                     service: str | None = None, proxy_config: str | None = None,
                     command: str | None = None, cafile: str | None = None) -> dict:
    """Stage 19: web UI ke liye same diagnosis + same JSON report payload (no separate logic)."""
    target = parse_target(url)
    results = run_pipeline(target, timeout=timeout, cafile=cafile)
    try:
        evidence = detect(results)
    except SignatureError:
        evidence = []
    upstream = None
    if upstream_spec and any(r.layer == "http" and not r.ok and r.error_kind == "HTTP_502" for r in results):
        up_host, up_port = upstream_spec
        upstream = tcp_layer.probe(up_host, up_port, timeout)
    verdict = build_verdict(results, evidence, target, upstream=upstream, command=command,
                            service=service, proxy_config=proxy_config)
    return sanitize_data({"target": asdict(target), "results": [asdict(r) for r in results],
                          "evidence": [asdict(e) for e in evidence], "verdict": asdict(verdict)})


def _run(argv: list[str] | None = None) -> int:
    # Windows ke purane console pe unicode (punycode wale hosts etc.) print crash na kare.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.web:
        from .web import serve
        return serve(port=args.port, timeout=args.timeout)
    if not args.url:
        parser.error("the following arguments are required: url (or use --web)")

    try:
        target = parse_target(args.url)
    except TargetError as exc:
        print(f"trace: error: {sanitize_text(exc)}", file=sys.stderr)
        return 2

    trace = LiveTrace(target, glyphs_for(console))
    animate = console.is_terminal and not args.no_anim     # file/pipe/CI mein animation nahi
    with (Live(trace, console=console, refresh_per_second=12, transient=False) if animate else nullcontext()):
        results = run_pipeline(target, timeout=args.timeout, on_result=trace.finish, on_start=trace.start,
                               cafile=args.cafile)
        trace.finalize()
    if not animate:
        console.print(trace)
    console.print()

    evidence = []
    try:
        evidence = detect(results)
    except SignatureError as exc:  # kharab signature file se tool crash nahi hona chahiye
        console.print(f"[yellow]detection skipped: {exc}[/yellow]")
    nodes = build_path(results, evidence)
    http_ran = any(r.layer == "http" for r in results)
    upstream = None
    if args.upstream and any(r.layer == "http" and not r.ok and r.error_kind == "HTTP_502" for r in results):
        up_host, up_port = args.upstream
        upstream = tcp_layer.probe(up_host, up_port, args.timeout)
    verdict = build_verdict(results, evidence, target, upstream=upstream, command=_trace_command(argv),
                            service=args.service, proxy_config=args.proxy_config)

    if args.details:
        console.print("[bold]DETAILS[/bold]  [dim](every layer, in full)[/dim]")
        console.print()
        for r in results:
            render_result(r)
        render_path(nodes)
        render_evidence(evidence, http_ran=http_ran)
        render_verdict(verdict)
    else:
        render_in_front(console, evidence, format_path(nodes) if http_ran else None, http_ran)
        console.print(result_box(verdict, results, trace.elapsed_ms()))
        console.print("[dim]more:  --details (every field)   --md report-x.md (save)   --no-anim[/dim]")
        console.print()

    fix_execution = None
    if args.fix and not verdict.ok:
        before_headline = verdict.headline
        after_headline = before_headline
        executed = fixexec.run_fix_steps(verdict.fix_steps)
        fixed = False
        if executed:
            console.print()
            console.print("[bold]Re-checking after fix actions...[/bold]")
            results = run_pipeline(target, timeout=args.timeout, cafile=args.cafile)
            evidence = []
            try:
                evidence = detect(results)
            except SignatureError as exc:
                console.print(f"[yellow]detection skipped: {exc}[/yellow]")
            upstream = None
            if args.upstream and any(r.layer == "http" and not r.ok and r.error_kind == "HTTP_502"
                                     for r in results):
                up_host, up_port = args.upstream
                upstream = tcp_layer.probe(up_host, up_port, args.timeout)
            verdict = build_verdict(results, evidence, target, upstream=upstream, command=_trace_command(argv),
                                    service=args.service, proxy_config=args.proxy_config)
            fixed = verdict.ok
            after_headline = verdict.headline
            if args.details:
                render_verdict(verdict)
            else:
                console.print(result_box(verdict, results))
        console.print()
        console.print(f"[bold]FIX RESULT:[/bold] {'FIXED' if fixed else 'NOT FIXED'}")
        console.print(f"  before: {sanitize_text(before_headline)}")
        console.print(f"  after:  {sanitize_text(after_headline)}")
        if not executed:
            console.print("  (no fix actions were executed)")
        fix_execution = {"enabled": True, "fixed": fixed, "before": before_headline,
                         "after": after_headline, "actions": executed}

    write_failed = False
    if args.md:
        write_failed |= not _write_output(
            args.md, to_markdown(target, results, evidence, verdict, fix_execution=fix_execution), "markdown")

    if args.report:
        body = {"target": asdict(target), "results": [asdict(r) for r in results],
                "evidence": [asdict(e) for e in evidence], "verdict": asdict(verdict)}
        if fix_execution is not None:
            body["fix_execution"] = fix_execution
        payload = sanitize_data(body)
        write_failed |= not _write_output(args.report, json.dumps(payload, indent=2), "report")

    return 0 if all(r.ok for r in results) and not write_failed else 1


def main(argv: list[str] | None = None) -> int:
    """CLI wrapper: koi bhi unexpected exception clean internal-error message bane, traceback nahi."""
    try:
        return _run(argv)
    except SystemExit:
        raise                                   # argparse errors already exit 2 with a clean message
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except Exception as exc:
        # Exception text kabhi server-controlled ho sakta hai (hostname, URL, TLS alert). Isliye
        # terminal boundary pe wahi sanitize hota hai jo baaki output pe hota hai.
        print(f"trace: internal error: {sanitize_text(f'{type(exc).__name__}: {exc}')}", file=sys.stderr)
        print("trace: this is a bug in traceract, not in the site you traced; "
              "set TRACERACT_DEBUG=1 and re-run to get a traceback.", file=sys.stderr)
        if os.environ.get("TRACERACT_DEBUG"):
            raise
        return 1
