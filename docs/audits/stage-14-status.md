# Stage 14 — Implementation Status

> **Live document.** Update this file after **every** completed fix, and whenever a fix changes state.
> Do not rely on conversation history: a fresh session must be able to resume from here.
>
> **Source of truth for findings:** [`technical-audit.md`](technical-audit.md)
> **Next stage (live):** [`stage-15-status.md`](stage-15-status.md)
> **Staged plan:** [`../../ROADMAP.md`](../../ROADMAP.md)
> **Actionable task list:** [`../../TODO.md`](../../TODO.md)

---

## 0. Snapshot

| Field | Value |
|---|---|
| Stage | **14 — correctness hardening** |
| Stage status | **COMPLETED** |
| Baseline commit | `7600a8a` (`main`) |
| Delivered commit | `6e4763d` (`Fix Stage 14 correctness and security issues`, pushed to `origin main`) |
| Worktree state after commit | clean; local `HEAD` equals `origin/main` |
| Implementation started | **Yes** |
| Fixes complete | **6 / 6** (B1, B2, B3, B4, B5, B6) + remediation F1/F2/F4/F7 |
| Fixes in progress | **0** |
| Fixes blocked | **0** |
| Regression tests added | **69** (58 Stage 14 + 11 remediation) |
| Last full suite run | 277 tests, 27.851 s, **OK** (2026-12-16, final after remediation) |
| Last updated | 2026-12-16 (committed; Stage 15 opened in [`stage-15-status.md`](stage-15-status.md)) |

**Rule:** a fix is only `COMPLETED` when (a) code is changed, (b) at least one regression test covers it,
(c) the full suite passes, and (d) this table and the fix section are updated with the command and result.

---

## 1. Status of the six Stage 14 fixes

| # | Fix | Severity | Status | Regression test | Notes |
|---|---|---|---|---|---|
| B1 | Safe redirect parsing + `BAD_REDIRECT` kind | Critical | **COMPLETED** | `tests.test_http.BadRedirectTests` (8), `tests.test_verdict.BadRedirectVerdictTests` (6) | `http_layer.py:148-177`, `verdict.py:463-470`; C2 folded in (`UNFOLLOWED_REDIRECT`) |
| B2 | Normalize trailing-dot hostnames | High | **COMPLETED** | `tests.test_target.TrailingDotTests` (7), `tests.test_tls.TlsTests.test_trailing_dot_host_is_verified_with_normalized_sni`, `tests.test_http.HttpTests.test_trailing_dot_target_sends_a_normalized_host_header` | `target.py:40-64` |
| B3 | Cookie parser / full value redaction | High (privacy) | **COMPLETED** | `tests.test_http.CookiePrivacyTests` (6), `tests.test_path_report.ReportTests.test_quoted_semicolon_cookie_value_never_reaches_markdown_or_json` | `http_layer.py:37-51`, `:88-91` |
| B4 | Sanitize control chars at output boundaries | High (security) | **COMPLETED** | `tests.test_security` (10) | `render.py:128`, `ui.py:287`, `report.py:90-96` |
| B5 | Real layer durations / per-layer deadline | High | **COMPLETED** | `tests.test_dns.TimingTests` (3), `tests.test_tcp.TcpTests` (3 timing cases), `tests.test_tls.TlsTests` (2), `tests.test_http.HttpTests` (2), `tests.test_path_report.ReportTests.test_layer_table_shows_the_reported_wall_duration` | `dns_layer.py`, `tcp_layer.py`, `tls_layer.py`, `http_layer.py`, `report.py` |
| B6 | CLI timeout validation + guarded report writes | Medium/High | **COMPLETED** | `tests.test_cli.CliTests` (7) | `cli.py:22-32`, `:35-99` |

Status vocabulary: **NOT STARTED** · **IN PROGRESS** · **BLOCKED** · **COMPLETED**.
When a fix is blocked, record the blocker and the exact question/decision needed in its section.

---

## 2. Per-fix tracking

Copy the template into a fix's section when work starts. Keep the original audit text in
`technical-audit.md`; do not rewrite findings here.

### Template

```text
Status: NOT STARTED | IN PROGRESS | BLOCKED | COMPLETED
Started: <date> by <session/commit>
Files changed: <paths>
Regression tests: <test ids>
Commands run: <exact command>
Result: <Ran N tests / OK | failure details>
Remaining issues: <or "none">
Follow-ups: <links to C/D/E items this exposed>
```

### B1 — Safe redirect parsing + `BAD_REDIRECT`

```text
Status: COMPLETED
Started: 2026-12-15
Files changed: traceract/layers/http_layer.py, traceract/verdict.py, tests/test_http.py, tests/test_verdict.py,
               README.md, docs/audits/technical-audit.md
Regression tests: tests.test_http.BadRedirectTests (8),
                  tests.test_verdict.BadRedirectVerdictTests (6),
                  tests.test_verdict.Coverage.KINDS includes BAD_REDIRECT and UNFOLLOWED_REDIRECT
Commands run: .venv\Scripts\python.exe -m unittest tests.test_http.BadRedirectTests tests.test_verdict.BadRedirectVerdictTests tests.test_verdict.Coverage -v
              .venv\Scripts\python.exe -m unittest discover -s tests -t .
Result: 16 tests OK (targeted); 240 tests in 22.098 s, OK (full suite)
Remaining issues: 3xx codes outside 301/302/303/307/308 are reported as UNFOLLOWED_REDIRECT, not followed
                 (by design). Redirects are still followed one connection per hop (unchanged).
C2 decision (documented in technical-audit.md §C2 and README "Limits"):
   1. 301/302/303/307/308 + usable Location -> followed (unchanged).
   2. 301/302/303/307/308 without a Location (missing/empty/blank) -> BAD_REDIRECT, confidence high,
      response URL + status in verdict, exit code 1.
   3. Location malformed (port out of range, invalid IPv6, no host) or scheme not http/https -> BAD_REDIRECT,
      offending target and redirecting hop both in the message/verdict.
   4. 300/304/305/306 -> UNFOLLOWED_REDIRECT, confidence medium. No 3xx can produce "ALL GOOD".
Pre-fix evidence (this session): /r-badport and /r-badipv6 raised ValueError tracebacks; /r-noloc, /r-ftp,
/r-javascript and /r-empty-loc returned ok=True. Post-fix repro output: every case returns a normal
LayerResult with kind BAD_REDIRECT/UNFOLLOWED_REDIRECT, the offending URL in the verdict, and a next step.
Acceptance criteria: met — verdict instead of traceback, offending URL visible, next step offered,
Coverage.KINDS updated.
```

### B2 — Trailing-dot hostnames

```text
Status: COMPLETED
Started: 2026-12-15
Files changed: traceract/target.py, tests/test_target.py, tests/test_tls.py, tests/test_http.py, README.md
Regression tests: tests.test_target.TrailingDotTests (7),
                  tests.test_tls.TlsTests.test_trailing_dot_host_is_verified_with_normalized_sni,
                  tests.test_http.HttpTests.test_trailing_dot_target_sends_a_normalized_host_header
Commands run: .venv\Scripts\python.exe -m unittest tests.test_target tests.test_tls tests.test_http -v
              .venv\Scripts\python.exe -m unittest discover -s tests -t .
Result: 58 tests OK (targeted, piped PowerShell shows exit 1 but "Ran 58 tests / OK");
        256 tests in 24.363 s, OK (full suite)
Remaining issues: A host made only of dots ("https://.") is a clean TargetError, not accepted.
Real-site repro: .venv\Scripts\python.exe -m traceract "https://www.python.org." --no-anim --timeout 5 --details
  -> DNS OK (4 addresses), TCP OK, TLS OK (TLSv1.3, cert for www.python.org, sni www.python.org, verified yes),
     HTTP OK 200, exit 0. curl.exe -sS -o NUL -w "%{http_code} %{ssl_verify_result}" "https://www.python.org."
  -> 200 0 (matches).
Acceptance criteria: met — real site succeeds and matches curl; Target.host normalized while Target.original
                     keeps the typed form; SNI and Host header normalized; IPv6 and punycode tests still pass.
```

### B3 — Cookie parser / redaction

```text
Status: COMPLETED
Started: 2026-12-15
Files changed: traceract/layers/http_layer.py, tests/test_http.py, tests/test_path_report.py
Regression tests: tests.test_http.CookiePrivacyTests (6),
                  tests.test_path_report.ReportTests.test_quoted_semicolon_cookie_value_never_reaches_markdown_or_json
Commands run: .venv\Scripts\python.exe -m unittest tests.test_http.CookiePrivacyTests tests.test_path_report.ReportTests -v
              .venv\Scripts\python.exe -m unittest discover -s tests -t .
Result: 12 tests OK (targeted); 216 tests in 17.856 s, OK (full suite)
Remaining issues: Unknown Set-Cookie attributes are dropped from `raw` by design (safe, but not echoed).
Acceptance criteria: met — SECRET absent from cookies[*].raw, headers, JSON and Markdown for quoted and
                     unquoted semicolon values; duplicate headers covered; existing cookie tests still pass.
```

### B4 — Output sanitization

```text
Status: COMPLETED
Started: 2026-12-15
Files changed: traceract/sanitize.py (new), traceract/render.py, traceract/ui.py, traceract/report.py,
               traceract/cli.py, tests/test_security.py (new)
Regression tests: tests.test_security.SanitizeTextTests (5), tests.test_security.RenderBoundaryTests (5)
Commands run: .venv\Scripts\python.exe -m unittest tests.test_security -v
              .venv\Scripts\python.exe -m unittest discover -s tests -t .
Result: 10 tests OK (targeted); 226 tests in 21.193 s, OK (full suite)
Remaining issues: Sanitization is applied at display/serialization boundaries only; LayerResult.data keeps raw
                 values (by design: layers collect facts). Non-string JSON scalars are untouched.
Pre-fix proof: with sanitize_text replaced by identity, rendered details contained a raw ESC and Markdown
               contained raw ESC + BEL; with the fix both are absent (script run in this session).
Acceptance criteria: met — CSI clear-screen (`\x1b[2J`) and OSC-8 hyperlink sequences in Server/Location
                     never reach terminal details, result box, in-front table, Markdown, or JSON payload.
```

### B5 — Real layer durations + per-layer deadline

```text
Status: COMPLETED
Started: 2026-12-15
Files changed: traceract/layers/dns_layer.py, traceract/layers/tcp_layer.py, traceract/layers/tls_layer.py,
               traceract/layers/http_layer.py, traceract/report.py, tests/test_dns.py, tests/test_tcp.py,
               tests/test_tls.py, tests/test_http.py, tests/test_path_report.py, README.md
Regression tests: tests.test_dns.TimingTests (3),
                  tests.test_tcp.TcpTests.test_headline_time_is_wall_time_and_stops_after_the_first_success,
                  tests.test_tcp.TcpTests.test_per_address_attempts_share_the_layer_budget,
                  tests.test_tcp.TcpTests.test_one_dead_address_completes_near_the_budget_not_a_multiple_of_it,
                  tests.test_tls.TlsTests.test_duration_covers_both_handshakes,
                  tests.test_tls.TlsTests.test_verify_handshake_gets_only_the_remaining_layer_budget,
                  tests.test_http.HttpTests.test_duration_includes_a_failed_redirect_hop,
                  tests.test_http.HttpTests.test_redirect_chain_is_bounded_by_the_layer_budget,
                  tests.test_path_report.ReportTests.test_layer_table_shows_the_reported_wall_duration
Commands run: .venv\Scripts\python.exe -m unittest tests.test_dns.TimingTests
                tests.test_tcp.TcpTests.test_headline_time_is_wall_time_and_stops_after_the_first_success
                tests.test_tcp.TcpTests.test_per_address_attempts_share_the_layer_budget
                tests.test_tls.TlsTests.test_duration_covers_both_handshakes
                tests.test_tls.TlsTests.test_verify_handshake_gets_only_the_remaining_layer_budget
                tests.test_http.HttpTests.test_duration_includes_a_failed_redirect_hop
                tests.test_http.HttpTests.test_redirect_chain_is_bounded_by_the_layer_budget -v
              .venv\Scripts\python.exe -m unittest tests.test_tcp.TcpTests.test_one_dead_address_completes_near_the_budget_not_a_multiple_of_it tests.test_path_report.ReportTests.test_layer_table_shows_the_reported_wall_duration -v
              .venv\Scripts\python.exe -m unittest discover -s tests -t .
Result: 9 tests run before the fix: 8 FAIL, 1 OK (the failure-path wall-time test);
        9 tests OK after; 2 extra acceptance tests OK; 266 tests in 26.875 s, OK (full suite)
Semantics now:
  * Each layer gets one cooperative wall-clock budget: `deadline = start + timeout`. Every DNS query, TCP
    connect, TLS handshake, HTTP hop and TLS verify retry receives only the remaining budget. Within a
    handshake/connection, connect and the following handshake/request re-read the remaining budget too, so
    one sequential pair cannot use 2x.
  * DNS `duration_ms` is the whole layer (A + AAAA + NS walk). `resolve_ms` (A+AAAA only) and `ns_ms` stay
    in `data` for detail views; the NS walk stops when the budget is gone. Resolver construction happens
    before the timer starts, so it is not included.
  * TCP stops at the first successful address. `attempts` lists what was tried, `untried` lists the rest;
    `duration_ms` is the wall time of what actually happened.
  * TLS `duration_ms` includes pass 1 + pass 2 (and any verify retry); pass 2 gets only the remaining budget.
    The first (loose) `ssl.create_default_context()` -- CA-store load, ~17 ms cold -- runs before the timer
    and is not included; the strict context is created inside the layer.
  * HTTP `duration_ms` is the whole redirect chain including a failed hop (failed hops carry `total_ms`);
    every hop gets only the remaining budget. The connect and the request of one hop share it.
  * TUI table, JSON `duration_ms` and the Markdown layer table all read the same field.
Compatibility impact (documented in README "Usage"/"Limits" and report Limits):
  * Before this stage `--timeout` was per operation (each DNS query/NS label, every TCP address, up to three
    TLS handshakes, every HTTP hop), even though the old README called it per-layer. It is now one shared
    budget per layer. A full run normally takes at most about 4x, but that is not a hard bound: the deadline
    is cooperative (no watchdog), and redirect-host `getaddrinfo` cannot be interrupted portably, so a slow
    resolver can overrun its layer.
  * `--report` JSON: DNS gains `resolve_ms`; TCP gains `untried` and no longer has `total_all_ips_ms`
    (it could not stay accurate once TCP stops at the first success); HTTP failed-hop entries gain `total_ms`.
    All `duration_ms` values are now wall times of the layer after setup (larger on slow paths).
  * No CLI flags or exit codes changed.
Repro (script in this session, same scenarios as technical-audit §H.3):
  DNS : wall=81.6 ms  duration=81.51 ms  ns_ms=80.32 ms
  TCP : wall=200.3 ms duration=200.19 ms tried=['192.0.2.1','127.0.0.1'] untried=['192.0.2.2','192.0.2.3']
        (first address dead, second live, 4 addresses total)
  HTTP: wall=504.6 ms duration=504.53 ms kind=TIMEOUT
        hops=[(302, None, 1.0), (None, 'TIMEOUT', 503.41)]
  TLS : wall=174.8 ms duration=157.14 ms handshakes=2
        (the ~17.6 ms gap is `create_default_context()` before the timer)
Remaining issues: deadlines are cooperative, not a watchdog thread. Blocking OS calls can overrun:
                 redirect-host `getaddrinfo` ignores the budget (stdlib has no portable timeout), and setup
                 calls outside the timer (first TLS context, DNS resolver) make `duration_ms` smaller than the
                 observed wall time. Tests allow 80-250 ms jitter; a slow resolver can take much longer.
                 A/AAAA are still sequential and TCP is still one-at-a-time: parallel/racing is Stage 16.
                 POSIX was not available in this session, and the wheel was not rebuilt because packaging
                 was not touched.
Acceptance criteria: met — per-layer durations are wall time (after setup); one dead address costs
                     ~one budget, not four; NS walk is bounded; TUI/JSON/Markdown share the field.
```

### B6 — CLI validation + guarded writes

```text
Status: COMPLETED
Started: 2026-12-15
Files changed: traceract/cli.py, tests/test_cli.py (new), README.md
Regression tests: tests.test_cli.CliTests (7)
Commands run: .venv\Scripts\python.exe -m unittest tests.test_cli -v
              .venv\Scripts\python.exe -m unittest discover -s tests -t .
Result: 7 tests OK (targeted); 247 tests in 21.645 s, OK (full suite)
Remaining issues: An internal error exits 1 (same as a traced failure); the message tells the user it is a bug.
                 `TRACERACT_DEBUG=1` re-raises for a traceback.
CLI checks (real process):
  python -m traceract "http://127.0.0.1:1/" --timeout -1  -> exit 2, "trace: error: argument --timeout:
      timeout must be greater than 0 seconds"
  ... --timeout nan                                       -> exit 2, "must be a finite number of seconds"
  ... --report <temp dir>                                 -> exit 1, "trace: error: could not write report file
      '<dir>': Permission denied", no traceback
Acceptance criteria: met — finite 0 < t <= 300 enforced by argparse (clean message, exit 2); --report/--md
                     OSError is a clean stderr message and exit 1; unexpected exceptions are caught at the
                     CLI boundary; 0/1/2 semantics preserved and documented in README.
```

### Independent-review remediation (F1, F2, F4, F7)

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/layers/http_layer.py, traceract/layers/tls_layer.py, traceract/cli.py,
               traceract/report.py, tests/test_http.py, tests/test_tls.py, tests/test_cli.py,
               README.md, TODO.md, docs/audits/stage-14-status.md, docs/audits/technical-audit.md
Regression tests (new, 11):
  F1  tests.test_http.CookiePrivacyTests.test_set_cookie2_values_are_redacted_like_set_cookie
      tests.test_http.CookiePrivacyTests.test_cookie_header_names_are_recognised_case_and_space_insensitively
      tests.test_cli.CookieRedactionEndToEndTests.test_set_cookie2_value_never_reaches_stdout_json_or_markdown
  F2  tests.test_http.BadRedirectTests.test_port_zero_is_rejected_not_defaulted
      tests.test_http.BadRedirectTests.test_parse_hop_url_keeps_none_and_zero_apart
      tests.test_http.BadRedirectTests.test_port_zero_redirect_can_never_produce_all_good
  F4  tests.test_http.HttpTests.test_connect_and_request_share_one_deadline
      tests.test_tls.TlsTests.test_connect_and_handshake_share_one_deadline
  F7  tests.test_cli.ErrorOutputSanitizationTests (3 tests)
Commands run:
  .venv\Scripts\python.exe -m unittest tests.test_tls tests.test_http tests.test_cli tests.test_security -v
    -> Ran 67 tests in 11.556 s, OK
  .venv\Scripts\python.exe -m unittest tests.test_tls -v   -> 16 tests OK
  .venv\Scripts\python.exe -m unittest tests.test_http -v  -> 36 tests OK
  .venv\Scripts\python.exe -m unittest tests.test_cli -v   -> 11 tests OK
  .venv\Scripts\python.exe -m unittest discover -s tests -t .
    -> Ran 277 tests in 27.851 s, OK
F1 fix: `_is_cookie_header()` treats `set-cookie` and `set-cookie2` the same (case/whitespace
        insensitive). The value is redacted in `cookies[*].raw` and in the stored `headers` list; the
        header stays present (so the report stays useful). `_orig` never enters `LayerResult.data`.
F2 fix: `_port_for()` keeps "no port" (`None` -> 80/443) separate from port `0` and rejects every port
        outside 1-65535 as `_BadRedirect`. `_fetch()` uses the same helper, so validation cannot drift.
        Repro: `Location: http://127.0.0.1:0/x` -> `BAD_REDIRECT`, exit 1; with a server on :80 the
        verdict is no longer "ALL GOOD".
F4 fix: TLS `_handshake()` re-reads `deadline - perf_counter()` before the connect and again before
        `do_handshake`; HTTP `_fetch()` does the same before connect, TLS wrap, and request. One
        connect+handshake/request pair can no longer consume 2x the layer budget.
F7 fix: both `trace: error:` (TargetError) and `trace: internal error:` go through `sanitize_text()`.
        ESC/BEL/OSC reach stderr only as visible `\x1b`/`\x07` text.
Docs: README Usage/Limits, report LIMITS and the B5 sections now say `--timeout` was per operation before
      and is now one shared per-layer budget; they no longer claim a hard 4x run bound; `getaddrinfo`
      (redirect hosts) and setup excluded from `duration_ms` (TLS context, DNS resolver) are documented.
Remaining limitations (unchanged by this remediation): deadline is cooperative, not a watchdog;
      redirect-host `getaddrinfo` cannot be interrupted portably; TLS/DNS setup is outside `duration_ms`;
      POSIX and a wheel build were not run in this session.
```

---

## 3. Regression tests required for Stage 14

These tests must be added with the fixes (each should fail before its fix). The full list, including
Stage 15+ tests, lives in `technical-audit.md` §G3.

| Test file | Cases | Covers |
|---|---|---|
| `tests/test_http.py` | `Location` with bad port; malformed IPv6 `Location`; 301 without `Location`; 302 to `ftp`; redirect-target `TIMEOUT` duration | B1, B5 |
| `tests/test_target.py` | `www.python.org.`; space in host; scoped IPv6; IPv4-mapped IPv6 | B2 (plus C8/C12 in Stage 15) |
| `tests/test_tls.py` | trailing-dot host; (Stage 15: `sni_sent is None` for IP) | B2 |
| `tests/test_http.py` | `sess="a; session=SECRET"`; `tok=a; session=SECRET`; duplicate `Set-Cookie` | B3 |
| `tests/test_security.py` (new) | `\x1b[2J` and OSC 8 in `Server`/`Location` absent from terminal + Markdown | B4 |
| `tests/test_cli.py` (new) | `--timeout -1`, `nan`, `0`; `--report <dir>`; `--md` unwritable; exit codes | B6 |
| `tests/test_dns.py`, `tests/test_tcp.py`, `tests/test_tls.py`, `tests/test_http.py` | duration = wall time (DNS NS walk, TCP early stop, TLS both handshakes, failed HTTP hop) | B5 |
| `tests/test_path_report.py` | Markdown layer table shows the same `duration_ms` as JSON/terminal | B5 |

**All six B1–B6 rows are written and passing.** The full suite is the record: 277 tests / OK (2026-12-16).

Remediation tests added after the independent review (F1/F2/F4/F7) are listed in the remediation section above.

---

## 4. Modified files tracking

Update when a fix touches code. The audit baseline is commit `7600a8a`.

| Date | Fix | Files | Tests added | Suite result |
|---|---|---|---|---|
| 2026-12-15 | audit only | `docs/audits/*`, `ROADMAP.md`, `TODO.md`, `AGENTS.md` | none | 209 tests / OK (baseline, pre-change) |
| 2026-12-15 | B3 | `traceract/layers/http_layer.py`, `tests/test_http.py`, `tests/test_path_report.py` | 7 | 216 tests / OK |
| 2026-12-15 | B4 | `traceract/sanitize.py` (new), `traceract/render.py`, `traceract/ui.py`, `traceract/report.py`, `traceract/cli.py`, `tests/test_security.py` (new) | 10 | 226 tests / OK |
| 2026-12-15 | B1 | `traceract/layers/http_layer.py`, `traceract/verdict.py`, `tests/test_http.py`, `tests/test_verdict.py`, `README.md`, `docs/audits/technical-audit.md` | 14 | 240 tests / OK |
| 2026-12-15 | B6 | `traceract/cli.py`, `tests/test_cli.py` (new), `README.md` | 7 | 247 tests / OK |
| 2026-12-15 | B2 | `traceract/target.py`, `tests/test_target.py`, `tests/test_tls.py`, `tests/test_http.py`, `README.md` | 9 | 256 tests / OK |
| 2026-12-15 | B5 | `traceract/layers/dns_layer.py`, `tcp_layer.py`, `tls_layer.py`, `http_layer.py`, `traceract/report.py`, `tests/test_dns.py`, `tests/test_tcp.py`, `tests/test_tls.py`, `tests/test_http.py`, `tests/test_path_report.py`, `README.md` | 11 | 266 tests / OK |
| 2026-12-16 | F1/F2/F4/F7 remediation | `traceract/layers/http_layer.py`, `tls_layer.py`, `traceract/cli.py`, `traceract/report.py`, `tests/test_http.py`, `tests/test_tls.py`, `tests/test_cli.py`, docs | 11 | 277 tests / OK |

---

## 5. Remaining issues and carry-over to Stage 15+

Stage 14 deliberately does **not** include these; they are tracked in `ROADMAP.md` and `technical-audit.md`.

- **C1** TLS trust-store disagreement, no `--cafile`, no chain visibility (environment-dependent; see audit §C1).
- **C2** 3xx without `Location` / unsupported scheme: **resolved in Stage 14 as part of B1** (`BAD_REDIRECT`
  for unfollowable redirects, `UNFOLLOWED_REDIRECT` for 300/304/305/306). Kept here only as a pointer to the
  audit finding that was folded in.
- **C3** skipped-DNS reason wrong for IP targets.
- **C4** `sni_sent` wrong for IP literals.
- **C5** signature loader type/encoding validation.
- **C6** IPv6 report heading uses `target.url`.
- **C7** userinfo persisted in `--report` JSON.
- **C8** scoped / IPv4-mapped IPv6 on Windows.
- **C9** Windows-only next-step commands.
- **C10** gzip bodies become mojibake.
- **C11** redirect-target `TIMEOUT`/`RESET` wording.
- **C12** host with spaces accepted.
- **D1–D8** duplication, docs drift, packaging metadata, signature coverage, test gaps, caching.
- **E** low-priority polish (private `cryptography` API, `finish()` zero-total, backticks in Markdown,
  broken pipe).
- **F** security/privacy items not fully covered by B3/B4 (userinfo, body snippets, private redirects,
  report file permissions).

---

## 6. Verification protocol (run before marking anything complete)

1. `.venv\Scripts\python.exe -m unittest discover -s tests -t .` from the repo root with `-t .`.
   - PowerShell: do **not** pipe through `Select-Object`/`2>&1 |`; trust `Ran N tests` / `OK`.
2. Run the specific new test(s) individually, e.g. `python -m unittest tests.test_http.HttpTests.test_bad_redirect`.
3. Re-run the audit repro from `technical-audit.md` §H for the fixed finding and record the new output.
4. If packaging changed: rebuild the wheel and confirm all 10 YAMLs + `trace` entry point.
5. Update §1, the fix section, §4, and `TODO.md` in the same change set.

**Never claim a test passed unless it was executed in this session and the output was seen.**

---

## 7. How to resume after compaction or a fresh session

1. Read `AGENTS.md` (working rules) → this file → `technical-audit.md` (findings) → `ROADMAP.md` → `TODO.md`.
2. Check `git log --oneline -5` and `git status` to see what actually landed versus what this file claims.
3. Find the first fix whose status is not `COMPLETED` in §1.
4. Re-read that fix's section in `technical-audit.md` (§B1–§B6) for the exact repro and acceptance criteria.
5. Implement test-first; run the suite; update this file and `TODO.md`.
6. Stage 14 is complete; Stage 15 work and its live state are in [`stage-15-status.md`](stage-15-status.md).
