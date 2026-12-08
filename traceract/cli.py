"""Entry point: python -m traceract <url>"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .pipeline import run_pipeline
from .render import console, render_result, render_target
from .target import TargetError, parse_target


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="traceract", description="Trace a request layer by layer.")
    p.add_argument("url", help="e.g. https://example.com or example.com:8443/path")
    p.add_argument("--timeout", type=float, default=5.0, help="per-layer timeout in seconds (default 5)")
    p.add_argument("--report", metavar="FILE", help="save the full raw result as JSON")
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

    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump({"target": asdict(target), "results": [asdict(r) for r in results]}, f, indent=2)
        console.print(f"report saved: {args.report}")

    return 0 if all(r.ok for r in results) else 1
