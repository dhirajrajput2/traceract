# AGENTS.md

`traceract` is a Python CLI that traces a web request (DNS -> TCP -> TLS -> HTTP), then explains where it broke,
why, how confident it is, and which CDN/WAF/proxy is on the path. README is user documentation; this file is for
working on the code.

## Commands

- Use the existing venv: `.venv\Scripts\python.exe` (Windows) or `.venv/bin/python` (Linux/macOS). Python 3.12 is
  installed; `pyproject.toml` requires >= 3.11.
- Full suite: `python -m unittest discover -s tests -t .` (~209 tests, ~16 s).
- One test: `python -m unittest tests.test_detect.DetectTests.test_cloudflare_real_output`
- Always run from the repo root with `-t .`: `tests/` is a package and files import `from tests.test_http import Handler`.
- There is no pytest, linter, formatter, typecheck, CI, or pre-commit config. Do not introduce one unless asked.
- Run the app without installing: `python -m traceract example.com` (or `trace ...` after `pip install -e .`).
  Useful flags: `--details`, `--no-anim`, `--report FILE.json`, `--md FILE.md`, `--timeout N`.
- PowerShell quirk: `python -m unittest ... 2>&1 | ...` makes PowerShell print `NativeCommandError` and return 1 even
  when tests pass. Trust the `Ran N tests` / `OK` summary (or run without the pipe, which exits 0).

## Architecture

- `cli.py` is the only wiring point: `parse_target` -> `run_pipeline` -> `detect` -> `build_path` -> `build_verdict`
  -> `ui`/`render`/`report`.
- `pipeline.py` runs `dns, tcp, tls, http` in order and stops at the first failure. New layer = register it in
  `pipeline.LAYERS`, plus `verdict.ORDER`/`_HANDLERS` and `ui.LAYERS`; a skipped layer is `data={"skipped": True}`.
  A plain-HTTP target skips TLS; an IP target skips DNS.
- Layers only collect raw facts into `LayerResult.data`; they never print or judge. Interpretation belongs in
  `verdict.py` (why/how sure/what next), `path.py` (path tiers), `render.py`/`ui.py` (terminal), `report.py`.
- `detect/engine.py` loads every `detect/signatures/*.yaml` at call time. Vendors are data, never code: adding a
  component means adding one YAML file.
- Code is organized in numbered "Stages" (docstrings and commit subjects `Stage N: ...`). `README.md` sections map to
  those stages.
- `detect/summarize()` keeps per-role confidence as well as per-component confidence; `path.py` tiers are
  Edge(cdn/waf) -> LB -> Proxy -> Origin, and order within a tier is alphabetical because it is unknown.

## Invariants enforced by tests

- Confidence is about the **cause** and is never inflated: a component gets its strongest single signal,
  corroborating signals only count separately, and `seen: docs` rules cap a verdict at medium.
- Every error kind a layer can emit needs its own verdict and next step (except `NO_ADDRESS`/`NO_CONNECTION`). The
  coverage list is `Coverage.KINDS` in `tests/test_verdict.py`; unknown kinds must fall back to a low-confidence
  generic verdict, not crash.
- Cookie values must never be stored, rendered, or serialized to JSON/markdown. Only names and flags may appear.
- Signature rules require `source`, `confidence`, `seen` (`live`|`docs`), and `http.header`/`http.cookie` also need
  `name`. Low-confidence rules need a `note`. Allowed sources/roles live in `detect/engine.py`.
- Every role used in YAML must have a word in `ui.ROLE_WORDS` (checked by `tests/test_ui.py`).
- A dependency must be added to **both** `pyproject.toml` and `requirements.txt` (packaging test compares them).
- Every package directory needs `__init__.py`, and `signatures/*.yaml` must stay in `[tool.setuptools.package-data]`.
  Dropping that line makes an installed build silently lose all signatures.

## Conventions and gotchas

- Internal comments, docstrings, and test docstrings are Hinglish (Hindi in Latin script); user-facing output, the
  README, and YAML `note` text are English. Match the surrounding style.
- Stdlib + `dnspython`, `rich`, `cryptography`, `pyyaml` only. HTTP is hand-rolled `http.client` HTTP/1.1; do not
  add `requests`/`httpx`.
- TLS deliberately performs two handshakes: verify-off to read the certificate, verify-on for the verdict. Raw cert
  data must survive verification failure.
- Redirects are followed manually, one connection per hop, body snippet capped at 2 KB, and the UA is
  `traceract/0.1 (diagnostic tool)`; these limits are documented and intentional.
- Output is UTF-8-reconfigured at CLI start; `TRACERACT_ASCII=1` or a legacy Windows console switches to ASCII
  glyphs. Animation auto-disables when stdout is not a terminal.
- Tests need no internet: they use local sockets/servers, generated certs, fake resolvers, and a fake clock. Rendering
  tests set `render.console.width` and restore it with `render.console._width = None`.
- `report-cf.md` and `report-python.md` are committed sample outputs. New run artifacts (`*.json`, `report*.md`) are
  gitignored; don't commit them.
