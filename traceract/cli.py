"""Entry point: python -m traceract <url>"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .detect.engine import SignatureError, detect
from .pipeline import run_pipeline
from .path import build_path
from .render import console, render_evidence, render_path, render_result, render_target, render_verdict
from .report import to_markdown
from .verdict import build_verdict
from .target import TargetError, parse_target


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="traceract", description="Trace a request layer by layer.")
    p.add_argument("url", help="e.g. https://example.com or example.com:8443/path")
    p.add_argument("--timeout", type=float, default=5.0, help="per-layer timeout in seconds (default 5)")
    p.add_argument("--report", metavar="FILE", help="save the full raw result as JSON")
    p.add_argument("--md", metavar="FILE", help="save a readable markdown report")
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

    render_target(target)
    try:
        results = run_pipeline(target, timeout=args.timeout, on_result=render_result)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130

    evidence = []
    try:
        evidence = detect(results)
    except SignatureError as exc:  # kharab signature file se tool crash nahi hona chahiye
        console.print(f"[yellow]detection skipped: {exc}[/yellow]")
    render_path(build_path(results, evidence))
    render_evidence(evidence, http_ran=any(r.layer == "http" for r in results))

    verdict = build_verdict(results, evidence, target)
    render_verdict(verdict)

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
