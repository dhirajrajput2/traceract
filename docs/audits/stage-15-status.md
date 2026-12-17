# Stage 15 — Implementation Status

> **Live document.** Update this file after **every** completed fix, and whenever a fix changes state.
> Do not rely on conversation history: a fresh session must be able to resume from here.
>
> **Source of truth for findings:** [`technical-audit.md`](technical-audit.md)
> **Previous stage record:** [`stage-14-status.md`](stage-14-status.md)
> **Staged plan:** [`../../ROADMAP.md`](../../ROADMAP.md)
> **Actionable task list:** [`../../TODO.md`](../../TODO.md)

---

## 0. Snapshot

| Field | Value |
|---|---|
| Stage | **15 — accuracy and communication** |
| Baseline commit | `6e4763d` (`Fix Stage 14 correctness and security issues`, `origin/main`) |
| Worktree state at start | clean |
| Implementation started | **Yes** |
| Fixes complete | **11 / 11** (C1, C3–C12; C2 was already completed in Stage 14) — C1 and C4 reopened and remediated 2026-12-17 |
| Fixes in progress | **0** |
| Fixes blocked | **0** |
| Last full suite run | **338 tests, OK** — `.venv\Scripts\python.exe -m unittest discover -s tests -t .` (2026-12-17) |
| Stage 15 commit | **Not committed, not pushed** (awaiting explicit approval) |
| Last updated | 2026-12-17 (independent-review remediation: C4 IP-literal verification, C1 invalid CA bundle) |

**Rule:** a fix is only `COMPLETED` when (a) code is changed, (b) at least one regression test covers it,
(c) the full suite passes, and (d) this table and the fix section are updated with the exact command and
result. Do not claim POSIX verification or a wheel rebuild unless they were actually run in this session.

**Scope guard:** Stage 15 is C1 and C3–C12 only. C2 was resolved in Stage 14 as part of B1 and must not be
reimplemented. Do not start Stage 16+ work here.

---

## 1. Finding inventory and status

| # | Finding | Severity | Status | Regression test (actual) |
|---|---|---|---|---|
| C1 | TLS trust disagreement, no `--cafile`, no chain visibility, box headline too absolute | High (accuracy/communication) | **COMPLETED** (invalid CA bundle remediated 2026-12-17) | `tests.test_tls`, `tests.test_cli`, `tests.test_verdict`, `tests.test_path_report`, `tests.test_http` |
| C2 | 3xx without usable `Location` reported as "ALL GOOD" | High | **COMPLETED in Stage 14** | `tests.test_http.BadRedirectTests`, `tests.test_verdict.BadRedirectVerdictTests` |
| C3 | Skipped-DNS reason wrong for IP targets | Medium | **COMPLETED** | `tests.test_verdict`, `tests.test_path_report` |
| C4 | `sni_sent` claims an IP was sent as SNI; `host_is_ip` unused | Medium | **COMPLETED** (IP-SAN verification regression remediated 2026-12-17) | `tests.test_tls` (`test_ip_literal_verifies_its_ip_san`, `ServerNameTests`), `tests.test_http` (`test_https_to_an_ip_literal_verifies_its_ip_san`) |
| C5 | Signature loader crashes on bad YAML/types/`http.body` without `regex` | Medium | **COMPLETED** | `tests.test_detect.SignatureFileTests` |
| C6 | IPv6 Markdown heading malformed; query dropped | Medium | **COMPLETED** | `tests.test_path_report` |
| C7 | `--report` JSON persists URL userinfo (`user:secret@`) | Medium (privacy) | **COMPLETED** | `tests.test_target`, `tests.test_cli` |
| C8 | Scoped IPv6 (`%25`) and IPv4-mapped IPv6 fail | Medium (correctness) | **COMPLETED** | `tests.test_target`, `tests.test_tcp`, `tests.test_tls` |
| C9 | Next-step commands are Windows-only | Medium (communication) | **COMPLETED** | `tests.test_verdict.PlatformCommandTests` |
| C10 | gzip/deflate bodies become mojibake snippets | Low/Medium | **COMPLETED** | `tests.test_http` |
| C11 | Redirect-target `TIMEOUT`/`RESET`/`EMPTY_RESPONSE` wording is generic | Low/Medium | **COMPLETED** | `tests.test_verdict` |
| C12 | `parse_target` accepts whitespace/control characters in hosts | Medium (validation) | **COMPLETED** | `tests.test_target` |

Status vocabulary: **NOT STARTED** · **IN PROGRESS** · **BLOCKED** · **COMPLETED**.

---

## 2. Implementation plan and dependency order

Work was deliberately ordered so host normalization landed before the layers that consume it, and so the
environment-dependent TLS work landed last. One finding per change set: failing regression test, smallest
code change, focused tests, then the full suite. The plan below is kept as written; §4 records what actually
landed.

### Phase A — input and addressing foundation

1. **C12 + C8 — host validation and IPv6 normalization** (`traceract/target.py`, `traceract/layers/tcp_layer.py`,
   `traceract/layers/tls_layer.py`, `traceract/layers/http_layer.py`).
   - Reject whitespace and C0/C1 control characters in the host with a clean `TargetError`.
   - Decode an RFC 6874 zone id written as `%25` back to `%` for sockets while keeping the display form.
   - Detect IPv4-mapped IPv6 (`::ffff:a.b.c.d`) and connect with `AF_INET`, or centralize address family
     selection through `getaddrinfo`.
   - Keep `Target.original` untouched (it is user input) except for the C7 redaction decision below.
   - Tests: `https://exa mple.com`, host with `\t`/ESC, `https://[fe80::1%25eth0]/`, `https://[::ffff:127.0.0.1]/`
     against local listeners where possible; assert no traceback and a clean failure when the address is not
     routable.

### Phase B — reporting and verdict accuracy

2. **C3 — skipped-layer reason** (`traceract/verdict.py`, possibly `traceract/report.py`).
   - Read `data["reason"]` (already mirrored by `ui.explain_layer`) and fall back to a per-layer sentence.
   - Make the TUI and Markdown agree; no layer may say "plain http, no TLS" when it was skipped for a
     different reason.
   - Tests: IP target (`DNS skipped: already an IP address`), plain HTTP (`TLS skipped: plain http`), and a
     pipe/Markdown path.
3. **C6 — IPv6 report heading and query policy** (`traceract/report.py`, `README.md`).
   - Build the heading from `Target.url`/`Target.authority` so brackets are correct.
   - Decide and document query handling. Preferred: keep the query out of the heading (privacy), state that
     it is kept in JSON/hop URLs; add a regression test for the exact heading.
4. **C7 — userinfo redaction** (`traceract/target.py`, `traceract/report.py`, `README.md`).
   - The tool never uses credentials. Keep `scheme/host/port/path/query`; drop or redact userinfo in the
     serialized `original` (and in anything derived from it) without changing the traced host.
   - Tests: `https://user:secret@example.com/a` → `secret` absent from JSON and Markdown; trace still targets
     `example.com`.

### Phase C — layer behaviour

5. **C4 — SNI for IP literals** (`traceract/layers/tls_layer.py`, `traceract/render.py`, `traceract/ui.py`).
   - Report `sni_sent = None` for IP literals and render `none (IP target)` in details and reports; keep SNI
     for hostnames, including trailing-dot normalization. **Corrected 2026-12-17:** do **not** pass
     `server_hostname=None` when `host_is_ip` — with `check_hostname=True` that raises `ValueError` and
     disables IP-SAN verification. Pass the IP literal itself; OpenSSL sends no SNI for IP addresses.
   - Tests: `https://127.0.0.1:PORT/` with a valid IP-SAN certificate verifies (`ok`, `verified`), reports
     `sni_sent is None`, and a server-side callback observes `None`; a DNS-SAN-only cert for an IP target is
     `HOSTNAME_MISMATCH`; a hostname still sends SNI.
6. **C10 — gzip/deflate snippets** (`traceract/layers/http_layer.py`, `README.md`).
   - Decompress `gzip` and `deflate` with stdlib before UTF-8 decoding; cap the decompressed snippet at the
     existing 2 KB limit and protect against decompression bombs with a bounded read.
   - Unknown encodings: skip the snippet and record a note instead of mojibake.
   - Tests: a local server that ignores `Accept-Encoding: identity` and returns gzip/deflate; assert readable
     text and a bounded size.
7. **C11 — redirect-target failure wording** (`traceract/verdict.py`).
   - For `TIMEOUT`/`RESET`/`EMPTY_RESPONSE` with `len(hops) > 1`, say "the redirect target …" consistently
     with the existing `REFUSED`/`UNREACHABLE`/`HANDSHAKE_FAILED` branch.
   - Tests: a 302 to a black-holed local port; assert the redirect wording and that the first hop is still
     named.

### Phase D — signatures and communication

8. **C5 — signature loader validation** (`traceract/detect/engine.py`, `tests/test_engine.py`).
   - Catch `UnicodeDecodeError` and wrap it in `SignatureError` naming the file.
   - Validate that `component`, `role`, `name`, `regex` are strings, `rules` is a list, `confidence`/`seen`
     are known scalars; reject list-typed values with a clean message.
   - Require `regex` for `http.body`; reject non-string `component`/`role`/`name`.
   - Tests: each Appendix H.9 case, plus a valid custom signature still loads.
9. **C9 — platform-aware next steps** (`traceract/verdict.py`, `tests/test_verdict.py`).
   - Generate Linux/macOS commands (`dig`, `traceroute`, `curl`) and Windows commands (`Resolve-DnsName`,
     `tracert`, `curl.exe`) from `sys.platform`; keep a deterministic helper for tests.
   - Tests: monkeypatch the platform and assert the expected command set; no Windows-only text on POSIX.

### Phase E — TLS communication (environment-dependent)

10. **C1 — `--cafile`, optional public-bundle fallback, chain display, honest headline**
    (`traceract/layers/tls_layer.py`, `traceract/cli.py`, `traceract/verdict.py`, `traceract/report.py`,
    `README.md`, `tests/test_tls.py`, `tests/test_cli.py`).
    - Expose `--cafile` (already supported underneath by `tls_layer.run`/`http_layer.run`). **Added 2026-12-17:**
      validate the bundle when options are parsed — a missing, empty, unreadable or non-PEM file is a clean
      exit-2 input error naming the file, never an internal error and never a silent fallback to the system store.
    - On verify codes 20/21, retry with the user bundle (if supplied) or a bundled Mozilla CA file when one
      is available; if that passes, report "chain valid with the public bundle; the local trust store cannot
      build it" at medium confidence. Never add an insecure-TLS switch.
    - Show the served chain only when `SSLSocket.get_unverified_chain()` exists (Python 3.13+); on 3.12 say
      the chain is unavailable rather than implying it is complete.
    - Headline: "TLS verification failed for this client" plus "compare with a browser" in next checks.
    - Tests: `--cafile` is parsed and threaded through; a synthetic verify-code-20 result gets the honest
      headline; chain rendering is skipped cleanly on 3.12.
    - **Do not** describe C1 as a deterministic bug without a fresh reproduction (audit §C1, §0.4).

---

## 3. Regression tests required

| File | Cases | Covers |
|---|---|---|
| `tests/test_target.py` | space/tab/ESC in host; `%25` zone; IPv4-mapped; userinfo not in `original` | C12, C8, C7 |
| `tests/test_tcp.py` | scoped/IPv4-mapped connect path and family selection | C8 |
| `tests/test_tls.py` | IP literal verifies its IP SAN with no SNI; DNS-SAN-only cert for an IP target is `HOSTNAME_MISMATCH`; hostname still sends SNI; valid/invalid/empty/unreadable cafile; public-bundle fallback for IP targets; chain unavailable on 3.12; honest headline | C4, C1 |
| `tests/test_http.py` | gzip/deflate snippet; unknown and stacked encoding notes; HTTPS to an IP literal with a valid IP SAN; unusable cafile layer error | C10, C4, C1 |
| `tests/test_detect.py` | non-UTF-8 YAML; list `role`/`confidence`/`source`; non-string `name`/`component`; `rules` not a list; `http.body` without/with `regex` | C5 |
| `tests/test_path_report.py` | IPv6 heading via `Target.authority`; query policy; skipped-DNS detail; public-bundle note | C6, C3, C1 |
| `tests/test_verdict.py` | skipped-DNS wording; redirect-target wording (`test_redirect_target_timeout_reset_and_empty_response_say_so`, `test_first_hop_failure_is_not_called_a_redirect_failure`, `test_failure_on_a_redirect_target_is_labelled_as_such`); platform commands; `BAD_CAFILE` verdicts | C3, C11, C9, C1 |
| `tests/test_cli.py` | `--cafile` accepted; missing and invalid/empty PEM are clean exit-2 input errors; userinfo absent from written JSON/Markdown | C1, C7 |

Every test must fail before its fix and pass after it. Unknown/new error kinds still need a verdict and a
`Coverage.KINDS` entry.

---

## 4. Per-fix tracking

Copy this template into a finding's section when work starts.

```text
Status: NOT STARTED | IN PROGRESS | BLOCKED | COMPLETED
Started/Finished: <date>
Files changed: <paths>
Regression tests: <test ids>
Commands run: <exact command>
Result: <Ran N tests / OK | failure details>
Remaining issues: <or "none">
```

### C1 — TLS trust communication

```text
Status: COMPLETED
Started/Finished: 2026-12-16; remediated 2026-12-17 (invalid --cafile content, see remediation section below)
Files changed: traceract/layers/tls_layer.py, traceract/layers/http_layer.py, traceract/cli.py,
               traceract/pipeline.py, traceract/verdict.py, traceract/render.py, traceract/report.py,
               traceract/models.py, README.md, AGENTS.md
Implementation: --cafile FILE (missing file = exit 2, threaded to TLS/HTTP only). The file is also validated at
                option-parse time: tls_layer.check_cafile() -> load_verify_context() turns a missing, empty,
                unreadable or non-PEM bundle into a clean `trace: error: argument --cafile: ...` with exit 2
                naming the file (no raw SSLError, no "this is a bug in traceract", no silent fallback to the
                system store). Direct layer callers get a normal BAD_CAFILE failure instead of an exception.
                On verify codes 20/21 without --cafile, an optional certifi bundle is tried once and recorded as
                public_bundle_ok; the verdict separates "served chain is fine" from "this trust store cannot build
                it" (medium), headline says "for this client", next checks add browser comparison and --cafile;
                served chain shown via get_unverified_chain() on 3.13+, chain_api=false + "not available" on 3.12.
                No insecure switch; check_hostname stays enabled.
Regression tests: tests.test_tls (public bundle true/false/absent, cafile skips fallback, chain_api honesty,
                  render lines, unusable/empty/non-PEM/unreadable cafile -> BAD_CAFILE/CAFileError, check_cafile
                  accepts a real bundle), tests.test_cli (missing cafile exit 2, invalid/empty PEM -> exit 2 with
                  no "this is a bug in traceract", cafile reaches tls/http only), tests.test_http (unusable cafile
                  -> BAD_CAFILE layer error), tests.test_verdict (headline + bundle wording, BadCafileVerdictTests,
                  Coverage.KINDS includes BAD_CAFILE for tls and http), tests.test_path_report (bundle note in table)
Commands run: .venv\Scripts\python.exe -m unittest tests.test_tls  -> Ran 33 tests, OK (2026-12-17)
              .venv\Scripts\python.exe -m unittest tests.test_cli  -> Ran 15 tests, OK (2026-12-17)
              .venv\Scripts\python.exe -m unittest tests.test_verdict  -> Ran 53 tests, OK (2026-12-17)
              .venv\Scripts\python.exe -m unittest tests.test_http  -> Ran 42 tests, OK (2026-12-17)
              .venv\Scripts\python.exe -m unittest discover -s tests -t .  -> Ran 338 tests, OK (2026-12-17)
Result: PASS
Remaining issues: the original code-20 observation was environment-dependent and was not reproduced; certifi is
                  optional, so the public-bundle check runs only when that package is installed. The 3.13 chain
                  path is unverified on this Python 3.12 environment.
```

### C3 — Skipped-layer reason

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/verdict.py, traceract/report.py
Implementation: _strip() carries data["reason"]; verdict prints "DNS skipped: <reason>" with a fallback; the
                Markdown layer table uses the same reason.
Regression tests: tests.test_verdict.test_skipped_layer_reason_comes_from_the_layer,
                  tests.test_path_report.test_skipped_dns_detail_uses_the_layer_reason
Commands run: .venv\Scripts\python.exe -m unittest tests.test_verdict tests.test_path_report  -> OK
Result: PASS
Remaining issues: none
```

### C4 — SNI for IP literals

```text
Status: COMPLETED
Started/Finished: 2026-12-16; reopened and corrected 2026-12-17 after independent review
Files changed: traceract/layers/tls_layer.py, traceract/layers/http_layer.py, traceract/render.py
Implementation: tls_layer.server_name(host, host_is_ip) is passed as server_hostname for every TLS handshake
                (TLS layer pass 1/pass 2/public-bundle retry and the first HTTP hop, including redirect hops).
                For IP literals it returns the IP itself (an IPv6 zone id is stripped): check_hostname stays
                True and the certificate is verified against its IP SAN. The earlier `server_hostname=None`
                was wrong -- with check_hostname=True it raises `ValueError: check_hostname requires
                server_hostname`, breaking all IP-literal HTTPS verification -- and unnecessary: OpenSSL sends
                no SNI extension for an IP address. sni_sent stays None; render prints "none (IP target)";
                hostnames still send SNI after trailing-dot normalization.
Regression tests: tests.test_tls.test_ip_literal_verifies_its_ip_san (IP-SAN cert + cafile: ok, verified,
                  sni_sent None, server callback None); test_ip_literal_sends_no_sni_and_reports_none (now also
                  asserts HOSTNAME_MISMATCH for a DNS-only cert, never a network verdict);
                  test_public_bundle_fallback_also_verifies_ip_targets; ServerNameTests (IPv4/IPv6/mapped/zone/
                  hostname); trailing-dot/SNI tests; tests.test_http.test_https_to_an_ip_literal_verifies_its_ip_san
Commands run: .venv\Scripts\python.exe -m unittest tests.test_tls  -> Ran 33 tests, OK (2026-12-17)
              .venv\Scripts\python.exe -m unittest tests.test_http  -> Ran 42 tests, OK (2026-12-17)
              .venv\Scripts\python.exe -m unittest discover -s tests -t .  -> Ran 338 tests, OK (2026-12-17)
Result: PASS
Remaining issues: the IP-SAN and no-SNI behaviour was verified live on Windows/Python 3.12.10 only (local TLS
                  server with an IP-SAN cert); scoped IPv6 live connect and the Python 3.13 chain path remain
                  untested here. Pending independent re-review.
```

### C5 — Signature loader validation

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/detect/engine.py, tests/test_detect.py
Implementation: SignatureError naming the file for non-UTF-8 bytes, non-mapping documents, non-string/empty
                component, non-list/empty rules, list-typed source/confidence/seen/role, non-string name/regex,
                and http.body without regex.
Regression tests: tests.test_detect.SignatureFileTests (nine new cases)
Commands run: .venv\Scripts\python.exe -m unittest tests.test_detect  -> Ran 46 tests, OK
Result: PASS
Remaining issues: none
```

### C6 — IPv6 report heading

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/report.py, README.md
Implementation: heading uses Target.authority so brackets are correct; the query is deliberately omitted from the
                heading and stays in JSON/hop URLs (documented in README Privacy).
Regression tests: tests.test_path_report.test_ipv6_heading_uses_brackets_and_omits_the_query
Commands run: .venv\Scripts\python.exe -m unittest tests.test_verdict tests.test_path_report  -> OK
Result: PASS
Remaining issues: none
```

### C7 — Userinfo redaction

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/target.py, README.md
Implementation: _redacted_original() drops userinfo from Target.original while keeping scheme/host/port/path/query;
                the traced host is unchanged. Reports and Markdown never contain the credentials.
Regression tests: tests.test_target.HostValidationTests (3 userinfo cases),
                  tests.test_cli.test_url_userinfo_is_not_written_to_json_or_markdown
Commands run: .venv\Scripts\python.exe -m unittest tests.test_target  -> OK
Result: PASS
Remaining issues: redirect URLs are still kept as-is and may contain tokens (documented).
```

### C8 — IPv6 edge cases

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/target.py, traceract/layers/tcp_layer.py, traceract/layers/tls_layer.py,
               traceract/layers/http_layer.py
Implementation: %25 zone ids decoded for sockets; tcp_layer.socket_address() maps ::ffff:a.b.c.d to AF_INET and
                keeps scoped IPv6 on AF_INET6; TLS and HTTP (including redirect hops) use the same helper.
Regression tests: tests.test_target.IPv6EdgeCaseTests, tests.test_tcp (family selection, mapped connect,
                  is_ip_literal), tests.test_tls
Commands run: .venv\Scripts\python.exe -m unittest tests.test_target tests.test_tcp tests.test_tls  -> OK
Result: PASS
Remaining issues: scoped IPv6 was tested at the socket-address level; no link-local interface was available for a
                  live scoped connect.
```

### C9 — Platform-aware next steps

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/verdict.py, tests/test_verdict.py
Implementation: _dns_cmd/_dns_records/_dns_walk/_trace_cmd/_curl read sys.platform at call time; Windows gets
                Resolve-DnsName/tracert/curl.exe, POSIX gets dig/traceroute/curl. "(WSL)" removed.
Regression tests: tests.test_verdict.PlatformCommandTests (win32, linux, darwin)
Commands run: .venv\Scripts\python.exe -m unittest tests.test_verdict  -> Ran 48 tests, OK
Result: PASS
Remaining issues: macOS uses the POSIX wording (traceroute is present there; no macOS-specific variant needed).
```

### C10 — gzip/deflate snippets

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/layers/http_layer.py, traceract/render.py, traceract/report.py, README.md
Implementation: gzip/x-gzip and zlib/raw deflate decoded before UTF-8; decompressobj(..., max_length) bounds the
                output at the existing 2 KB limit; unknown encodings skip the snippet and record body_note;
                stacked encodings (for example "gzip, br") are not partially decoded -- the snippet is skipped
                with a note instead of producing half-decoded mojibake (2026-12-17).
Regression tests: tests.test_http (gzip, deflate, raw deflate, bounded size, unknown encoding note, stacked
                  encoding note)
Commands run: .venv\Scripts\python.exe -m unittest tests.test_http  -> Ran 42 tests, OK (2026-12-17)
Result: PASS
Remaining issues: brotli needs a third-party decoder, so it is reported, not decoded (no new dependency).
```

### C11 — Redirect-target wording

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/verdict.py
Implementation: TIMEOUT/RESET/EMPTY_RESPONSE use len(hops) > 1 and say "redirect target" plus "the first hop
                answered"; a first-hop failure gets its own wording instead of claiming a redirect.
Regression tests: tests.test_verdict.test_redirect_target_timeout_reset_and_empty_response_say_so,
                  test_first_hop_failure_is_not_called_a_redirect_failure,
                  test_failure_on_a_redirect_target_is_labelled_as_such
Commands run: .venv\Scripts\python.exe -m unittest tests.test_verdict  -> Ran 48 tests, OK
Result: PASS
Remaining issues: none
```

### C12 — Host validation

```text
Status: COMPLETED
Started/Finished: 2026-12-16
Files changed: traceract/target.py, README.md
Implementation: whitespace and C0/C1 control characters (including ESC and DEL) in the host raise TargetError;
                the CLI prints it with exit 2. Full IDNA label validation was not added.
Regression tests: tests.test_target.HostValidationTests
Commands run: .venv\Scripts\python.exe -m unittest tests.test_target  -> OK
Result: PASS
Remaining issues: bare invalid labels (for example underscores) still reach DNS and fail there; they cannot
                  inject spaces or terminal control bytes.
```

### Remediation after independent review (2026-12-17)

The independent review of the Stage 15 work found two genuine defects and three small related items. All were
fixed in this change set; C1 and C4 above were updated in place and are summarised here.

```text
Status: COMPLETED (2026-12-16 Stage 15 findings; remediation verified 2026-12-17)
Defect 1 (C4, blocking): `server_hostname=None if host_is_ip else host` broke IP-literal TLS verification.
  With check_hostname=True (ssl.create_default_context), Python raises
  `ValueError: check_hostname requires server_hostname`; TLS reported VERIFY_INCONCLUSIVE "network problem" and
  HTTP reported a raw ValueError for a valid IP-SAN certificate, and the C1 public-bundle retry was wrong for
  IP targets too. Fix: tls_layer.server_name() passes the IP literal itself as server_hostname (zone stripped
  for scoped IPv6) in tls_layer._handshake and http_layer._fetch; check_hostname stays enabled, IP SAN is
  verified, and no SNI is sent (CPython/OpenSSL behaviour, verified by the server-side callback in tests).
Defect 2 (C1, high): an empty/invalid/unreadable --cafile escaped as ssl.SSLError and the CLI printed
  "trace: internal error ... this is a bug in traceract" with exit 1. Fix: tls_layer.load_verify_context()
  wraps context creation and raises CAFileError; tls_layer.check_cafile() is used by cli.readable_file so bad
  bundles are a clean `trace: error: argument --cafile: not a usable PEM CA bundle: <path> (<reason>)` with
  exit 2 before any network work; the TLS and HTTP layers also return a normal BAD_CAFILE failure for direct
  API callers (verdict handlers in tls and http, listed in Coverage.KINDS). Valid bundles behave as before;
  there is no silent fallback to the system store.
Related items: models.py Target.original comment corrected (C7); dead TLS skipped branch removed from
  report._layer_detail; stacked Content-Encoding responses are reported as skipped with a note instead of being
  half-decoded; README/AGENTS/technical-audit wording corrected for C4, --cafile input handling and stacked
  encodings; C11 test attribution in §3 corrected to tests/test_verdict.py.
Files changed: traceract/layers/tls_layer.py, traceract/layers/http_layer.py, traceract/cli.py,
               traceract/verdict.py, traceract/report.py, traceract/models.py, tests/test_tls.py,
               tests/test_http.py, tests/test_cli.py, tests/test_verdict.py, README.md, AGENTS.md,
               docs/audits/technical-audit.md, docs/audits/stage-15-status.md
Regression tests: tests.test_tls.TlsTests.test_ip_literal_verifies_its_ip_san,
                  test_ip_literal_sends_no_sni_and_reports_none (HOSTNAME_MISMATCH control),
                  test_public_bundle_fallback_also_verifies_ip_targets,
                  test_unusable_cafile_is_a_clean_layer_error_not_a_crash,
                  test_check_cafile_accepts_a_real_bundle_and_rejects_a_bad_one,
                  test_unreadable_cafile_is_a_clean_error, tests.test_tls.ServerNameTests;
                  tests.test_http.HttpTests.test_stacked_content_encodings_skip_the_snippet_with_a_note,
                  HttpsTests.test_https_to_an_ip_literal_verifies_its_ip_san,
                  HttpsTests.test_unusable_cafile_is_a_layer_error_not_a_crash;
                  tests.test_cli.CliTests.test_unusable_cafile_content_is_a_clean_input_error;
                  tests.test_verdict.BadCafileVerdictTests, Coverage.KINDS BAD_CAFILE entries
Commands run: .venv\Scripts\python.exe -m unittest tests.test_tls  -> Ran 33 tests, OK
              .venv\Scripts\python.exe -m unittest tests.test_http  -> Ran 42 tests, OK
              .venv\Scripts\python.exe -m unittest tests.test_cli  -> Ran 15 tests, OK
              .venv\Scripts\python.exe -m unittest tests.test_verdict  -> Ran 53 tests, OK
              .venv\Scripts\python.exe -m unittest discover -s tests -t .  -> Ran 338 tests, OK
Result: PASS (338 tests, OK; 13 new regression tests over the 325 from 2026-12-16)
Remaining issues: the 3.13 chain display, scoped IPv6 live connect and POSIX/wheel runs remain unverified in
                  this Windows/Python 3.12.10 environment (documented in README); independent re-review pending.
```

---

## 5. Verification protocol

1. `.\venv\Scripts\python.exe -m unittest discover -s tests -t .` from the repo root with `-t .`.
   PowerShell: trust `Ran N tests` / `OK`; a pipe may report `NativeCommandError`.
2. Run each new test individually before the full suite.
3. Re-run the matching audit repro from `technical-audit.md` §H and record the new output.
4. `python -m compileall -q traceract tests` and `git diff --check` before reporting.
5. If packaging is touched, rebuild the wheel and confirm all signatures and the `trace` entry point.
6. Update this file, §1, §4, and `TODO.md` in the same change set.

**Never claim a test passed unless it was executed in this session and the output was seen.**

---

## 6. How to resume after compaction or a fresh session

1. Read `AGENTS.md` → this file → `technical-audit.md` (findings) → `ROADMAP.md` → `TODO.md`.
2. Check `git log --oneline -5` and `git status`; the Stage 14 commit is `6e4763d`, and Stage 15 changes are
   expected to be uncommitted until the user explicitly approves a commit.
3. §1 shows all Stage 15 findings `COMPLETED`. If a later session finds a regression, reopen that finding here
   before changing code, and keep C2 marked as resolved in Stage 14.
4. Do not start Stage 16+ work; Stage 15 is implementation-complete and only awaits review/commit approval.
