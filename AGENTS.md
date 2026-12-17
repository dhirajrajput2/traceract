# AGENTS.md

`traceract` is a Python CLI that traces a web request (DNS -> TCP -> TLS -> HTTP), then explains where it broke,
why, how confident it is, and which CDN/WAF/proxy is on the path. README is user documentation; this file is for
working on the code.

## Start here (read before touching code)

Repository docs are the source of truth. Do not rely on conversation history, and do not assume a fresh session
remembers an audit or a plan:

1. Read this file.
2. Read `docs/audits/stage-15-status.md` for the live state of the current stage.
3. Read `docs/audits/technical-audit.md` before modifying any module it lists; it holds the complete findings,
   reproductions, affected files, and acceptance criteria.
4. Read `ROADMAP.md` (staged plan) and `TODO.md` (actionable tasks). Stage 14's completion record is
   `docs/audits/stage-14-status.md`.

Rules for every session:

- **Resume from the repo, not from chat.** After compaction or in a new session, check
  `docs/audits/stage-15-status.md`. Stage 15 is implementation-complete; if every finding is still `COMPLETED`,
  do not invent work and do not start Stage 16 — wait for the user's review or commit approval.
- **Update the live stage status file after each completed fix** (`docs/audits/stage-15-status.md` for Stage
  15; status, files, tests, exact command, result, remaining issues) and keep `TODO.md` in sync in the same
  change set.
- **Preserve security and privacy requirements.** Cookie values must never be stored, rendered, or serialized;
  server-controlled text must be sanitized before terminal/report output; never add an insecure-TLS switch.
  `technical-audit.md` §F lists the full set.
- **Never claim a test passed unless it was executed in this session and the output was seen.** Record the exact
  command and the `Ran N tests` / `OK` result.
- **A fix is complete only when** code changed, a regression test covers it, the full suite passes, and the status
  file is updated.
- **Do not start a later stage** (16+) until the current stage is complete or explicitly deferred in the status
  file.
- **Do not commit or push without approval.**

## Commands

- Use the existing venv: `.venv\Scripts\python.exe` (Windows) or `.venv/bin/python` (Linux/macOS). Python 3.12 is
  installed; `pyproject.toml` requires >= 3.11.
- Full suite: `python -m unittest discover -s tests -t .` (338 tests, ~30 s after Stage 15 remediation).
- One test: `python -m unittest tests.test_detect.DetectTests.test_cloudflare_real_output`
- Always run from the repo root with `-t .`: `tests/` is a package and files import `from tests.test_http import Handler`.
- There is no pytest, linter, formatter, typecheck, CI, or pre-commit config. Do not introduce one unless asked.
- Run the app without installing: `python -m traceract example.com` (or `trace ...` after `pip install -e .`).
  Useful flags: `--details`, `--no-anim`, `--report FILE.json`, `--md FILE.md`, `--timeout N`, `--cafile FILE.pem`.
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
- TLS verification keeps `check_hostname=True`: `server_hostname` is always the target host, **including IP
  literals** (`tls_layer.server_name()` strips an IPv6 zone). Passing `None` for an IP target raises
  `ValueError: check_hostname requires server_hostname`; OpenSSL already sends no SNI for IP literals, so
  `sni_sent=None` stays truthful. `--cafile` must load as a PEM bundle: invalid/empty/unreadable files are clean
  CLI input errors (exit 2) and layer-level `BAD_CAFILE` failures, never internal errors or a silent fallback to
  the system store.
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
- TLS deliberately performs two handshakes: verify-off to read the certificate, verify-on for the verdict. On
  verify codes 20/21 (and only then) one extra handshake may test the public `certifi` bundle when that optional
  package is installed. Raw cert data must survive verification failure; there is no insecure-TLS switch.
  `tls_layer.load_verify_context()` is the only verifying-context factory; `tls_layer.check_cafile()` is what the
  CLI `--cafile` option uses to turn bad bundles into exit 2 before any network work.
- Redirects are followed manually, one connection per hop, body snippet capped at 2 KB (gzip/deflate decoded,
  other or stacked encodings reported not decoded), and the UA is `traceract/0.1 (diagnostic tool)`; these limits
  are documented and intentional.
- Output is UTF-8-reconfigured at CLI start; `TRACERACT_ASCII=1` or a legacy Windows console switches to ASCII
  glyphs. Animation auto-disables when stdout is not a terminal.
- Tests need no internet: they use local sockets/servers, generated certs, fake resolvers, and a fake clock. Rendering
  tests set `render.console.width` and restore it with `render.console._width = None`.
- `report-cf.md` and `report-python.md` are committed sample outputs. New run artifacts (`*.json`, `report*.md`) are
  gitignored; don't commit them.
