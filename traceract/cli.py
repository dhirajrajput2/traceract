"""Entry point: python -m traceract <url>"""
from __future__ import annotations

import argparse
import json
import sys
from contextlib import nullcontext
from dataclasses import asdict

from rich.live import Live

from .detect.engine import SignatureError, detect
from .pipeline import run_pipeline
from .path import build_path, format_path
from .render import console, render_evidence, render_path, render_result, render_verdict
from .ui import LiveTrace, glyphs_for, render_in_front, result_box
from .report import to_markdown
from .verdict import build_verdict
from .target import TargetError, parse_target


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="traceract", description="Trace a request layer by layer.")
    p.add_argument("url", help="e.g. https://example.com or example.com:8443/path")
    p.add_argument("--timeout", type=float, default=5.0, help="per-layer timeout in seconds (default 5)")
    p.add_argument("--report", metavar="FILE", help="save the full raw result as JSON")
    p.add_argument("--md", metavar="FILE", help="save a readable markdown report")
    p.add_argument("-d", "--details", action="store_true",
                   help="show every field of every layer (default: short plain-English summary)")
    p.add_argument("--no-anim", action="store_true",
                   help="no live animation (it is switched off automatically when output is not a terminal)")
    return p


def main(argv: list[str] | None = None) -> int:
    # Windows ke purane console pe unicode (punycode wale hosts etc.) print crash na kare.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    args = _build_parser().parse_args(argv)

    try:
        target = parse_target(args.url)
    except TargetError as exc:
        print(f"traceract: error: {exc}", file=sys.stderr)
        return 2

    trace = LiveTrace(target, glyphs_for(console))
    animate = console.is_terminal and not args.no_anim     # file/pipe/CI mein animation nahi
    try:
        with (Live(trace, console=console, refresh_per_second=12, transient=False) if animate else nullcontext()):
            results = run_pipeline(target, timeout=args.timeout, on_result=trace.finish, on_start=trace.start)
            trace.finalize()
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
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
    verdict = build_verdict(results, evidence, target)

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

    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(to_markdown(target, results, evidence, verdict))
        console.print(f"markdown saved: {args.md}")

    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump({"target": asdict(target), "results": [asdict(r) for r in results],
                       "evidence": [asdict(e) for e in evidence],
                       "verdict": asdict(verdict)}, f, indent=2)
        console.print(f"report saved: {args.report}")

    return 0 if all(r.ok for r in results) else 1
