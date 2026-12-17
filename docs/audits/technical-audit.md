# Traceract — Technical Audit

> **Status:** Audit complete. **Stage 14 implemented and committed** (`6e4763d`); **Stage 15 implemented and
> verified but not committed** (338 tests, OK — awaiting approval after 2026-12-17 remediation; see
> `stage-15-status.md`).
> **Document control:** created 2026-12-15; baseline commit `7600a8a` (`main`); repository
> `C:\Users\Deigh\Downloads\Dhiraj\traceract\traceract`.
> **Companion documents:** [`stage-15-status.md`](stage-15-status.md) (live Stage 15 state),
> [`stage-14-status.md`](stage-14-status.md) (Stage 14 completion record),
> [`../../ROADMAP.md`](../../ROADMAP.md) (staged plan), [`../../TODO.md`](../../TODO.md) (actionable tasks).
>
> This document is the persistent source of truth for the audit. It must remain complete even if the
> original conversation is lost. Do not shorten findings when editing it; append dated notes instead.
> **2026-12-16 update:** Stage 14 (B1–B6 plus remediation F1/F2/F4/F7) is complete; full suite
> `Ran 277 tests`, `OK`. C2 was resolved as part of B1. The findings below are kept as history.

---

## 0. Method and baseline

### 0.1 Scope

Full, read-only technical audit of Traceract covering:

- architecture and data flow;
- diagnostics accuracy (DNS, TCP, TLS, HTTP, IPv4/IPv6);
- fingerprinting, confidence scoring, path reconstruction;
- timeouts, total runtime, performance;
- CLI behaviour and exit codes;
- JSON and Markdown reports;
- packaging and cross-platform behaviour;
- security, privacy, and test coverage.

No application source code was changed during the audit. All experiments were run from temporary files
outside the repository; `git status` was clean after the audit.

### 0.2 Method

- Read every module in `traceract/` and all tests in `tests/`.
- Read all ten files in `traceract/detect/signatures/`.
- Ran the full suite, built a wheel, ran `pip check` and `compileall`.
- Ran targeted probes with local HTTP/TLS servers, generated certificates, fake resolvers, and real
  DNS/TLS connections:
  - malformed and missing `Location` headers;
  - redirect-target timeouts;
  - quoted/semicolon cookie values;
  - IPv6 (global, scoped, IPv4-mapped) HTTP/TCP/TLS;
  - trailing-dot hostnames;
  - IP-literal SNI;
  - control characters in server headers;
  - invalid CLI timeout values and unwritable report paths;
  - malformed signature YAML;
  - real TLS chain verification for `example.com`.

Probes are **experiments**, not repository tests. Where a result is described as "confirmed", the exact
reproduction is recorded in the finding and in Appendix H.

### 0.3 Baseline results (executed in this audit)

| Check | Command | Result |
|---|---|---|
| Full test suite | `.venv\Scripts\python.exe -m unittest discover -s tests -t .` | **Ran 209 tests in 16.730 s — OK** |
| Dependency consistency | `python -m pip check` | `No broken requirements found.` |
| Syntax/import compile | `python -m compileall -q traceract tests` | `compileall OK` |
| Wheel contents | `pip wheel . --no-deps` + inspect ZIP | 10 signature YAMLs and `trace = traceract.cli:main` present |
| CLI entry point | `trace --help` | Works; `prog="trace"` |
| Module entry point | `python -m traceract …` | Works |

**Important:** the existing suite passes **despite** the bugs documented below. Those bugs are not
covered by the current tests. No claim is made that the planned regression tests have been written or run.

> **2026-12-16 note:** this table is the *audit baseline* (commit `7600a8a`, 209 tests). After Stage 14 the
> suite is **277 tests, OK**; see [`stage-14-status.md`](stage-14-status.md) for per-fix commands and results.
> POSIX and a wheel rebuild were not performed in the Stage 14 session and are not claimed.

### 0.4 Audit-era environment caveat

One TLS observation was **transient and environment-dependent** (see C1). On the first run,
`trace example.com` reported `UNTRUSTED_ISSUER` while `curl`/`openssl` verified the same chain; a repeat
run minutes later succeeded with the same leaf certificate. It is therefore recorded as an accuracy and
communication gap, **not** as a deterministic code bug. Do not treat C1 as "reproducible on every machine".

---

## A. Architecture overview

### A1. End-to-end flow

```
parse_target()                     # target.py: URL -> Target (scheme/host/port/path, punycode, IPv6)
      |
run_pipeline()                     # pipeline.py: dns -> tcp -> tls -> http, stop on first failure
  dns_layer.run()                  # A/AAAA, CNAME chain, NS walk (best effort)
  tcp_layer.run()                  # connect to every A/AAAA address, classify
  tls_layer.run()                  # handshake 1 (verify off, read cert) + handshake 2 (verify on)
  http_layer.run()                 # manual redirect chain, every hop's raw headers/cookies/timings
      |
detect()                           # detect/engine.py: YAML rules -> Evidence (never inflates confidence)
build_path()                       # path.py: Edge -> LB -> Proxy -> Origin
build_verdict()                    # verdict.py: first failed layer -> why / how sure / next checks
render_* / to_markdown / JSON      # render.py, ui.py, report.py, cli.py
```

Each layer only collects raw facts in `LayerResult.data`; interpretation lives in `verdict.py`, `path.py`,
`render.py`, `ui.py`, and `report.py`. This separation is the strongest structural property of the codebase
and must be preserved.

### A2. Module map

| Area | Files | Responsibility |
|---|---|---|
| Input | `traceract/target.py`, `traceract/models.py` | URL parsing, `Target.authority` (IPv6 brackets), IDNA/punycode, shared dataclasses |
| Layers | `traceract/layers/dns_layer.py`, `tcp_layer.py`, `tls_layer.py`, `http_layer.py` | Raw observations + machine-readable `error_kind`; never print or judge |
| Orchestration | `traceract/pipeline.py` | `LAYERS` order; stops at first failure; `data={"skipped": True}` for intentional skips |
| Detection | `traceract/detect/engine.py`, `traceract/detect/signatures/*.yaml` | Data-driven vendors; 10 YAML files, 39 rules; per-role confidence |
| Interpretation | `traceract/verdict.py`, `traceract/path.py` | Failure cause, confidence, next checks, path tiers |
| Output | `traceract/render.py`, `traceract/ui.py`, `traceract/report.py`, `traceract/cli.py` | Terminal, live animation, Markdown/JSON, wiring and exit codes |
| Tests | `tests/*.py` | Local sockets/servers, generated certs, fake DNS resolver, fake clock |

### A3. What is genuinely good (preserve these)

- **Clear layering** and a single wiring point (`cli.py`); adding a layer is documented and realistic.
- **Honest confidence model**: strongest single signal wins, corroborating signals counted separately,
  `seen: docs` capped where it matters; no "we detected X" inflation.
- **Cookie values are not stored in the normal path**: names/flags only, `_orig` stripped from JSON; tests
  enforce it (the semicolon edge case is a bug, B3, not a design failure).
- **Verification-on TLS by default** (second handshake); raw certificate data survives verification
  failure; there is no `--insecure`.
- **Data-driven signatures** with validation of `source`, `confidence`, `seen`, `name`, and `role`; missing
  YAML files raise instead of silently meaning "no CDN".
- **Tests never touch the internet**: local HTTP/TLS servers, generated certs, fake resolvers, fake clock.
- **README limits are mostly honest**: HTTP/1.1 only, one IP for TLS/first hop, redirects reconnect,
  firewalls inferred rather than observed.

### A4. Complexity and duplication hot spots

- Four copies of `_ms()`: `dns_layer.py:46`, `tcp_layer.py:39`, `tls_layer.py:49`, `http_layer.py:33`.
- Two "interesting headers" lists that already differ: `render.py:80-81` (has `x-powered-by`) and
  `report.py:91-92` (has `x-amz-cf-pop`).
- Four role registries that must stay in sync: `engine.ROLES` (`engine.py:34`), `ui.ROLE_WORDS`
  (`ui.py:37`), `path._TIERS` (`path.py:18`), `verdict._EDGE_ROLES` (`verdict.py:19`).
- Two URL renderers: `Target.url` is correct (`models.py:26-28`); `report.to_markdown` builds its own
  (`report.py:48`) and gets IPv6 wrong (C6).
- Two skip-reason renderers: `ui.explain_layer` is correct (`ui.py:85-86`); `verdict._ran_summary` is not
  (`verdict.py:517-518`) (C3).
- Four layer-specific duration models, each measuring a different subset of wall time (B5).
- `report._layer_detail` and `ui.explain_layer` duplicate layer summarisation with different edge-case
  handling (D1, D3).

---

## B. Critical confirmed bugs (Stage 14 scope)

Stage 14 is defined as B1–B6. Each finding below includes reproduction evidence, impact, fix, affected
files, and acceptance criteria. All six are **COMPLETED** (plus remediation F1/F2/F4/F7).

> **Status note (2026-12-16):** Stage 14 is complete and committed as `6e4763d`; the live record is
> [`stage-14-status.md`](stage-14-status.md). The text below is the original audit record and is not
> rewritten.

### B1. A remote `Location` header can crash the CLI with a traceback — Critical

**Status:** Confirmed. A server (or an intercepted response) can terminate the tool instead of producing a
diagnosis.

`http_layer.run` parses the next URL at the top of the redirect loop, **outside** the `try` that classifies
hop errors:

- `http_layer.py:149` — `u = urlsplit(url)`
- `http_layer.py:152` — `port = u.port or ...` (raises on an out-of-range port)
- `http_layer.py:166-167` — `urljoin` / `urlsplit(nxt)` for the `Location` value

Probe against a local 302 server:

| `Location` value | Result |
|---|---|
| `http://example.com:99999/x` | **crash**: `ValueError: Port out of range 0-65535` |
| `http://[::1` | **crash**: `ValueError: Invalid IPv6 URL` |

**Impact:** no verdict, no report, Python traceback; violates the tool's promise ("explain where the
request broke"). It is also a remote crash vector for any server the user traces.

**Fix:** parse and validate redirect targets inside the per-hop `try`; add a `BAD_REDIRECT` error kind
(with a verdict and next step); append the failed hop to `hops`; return a normal `LayerResult`. Add
`BAD_REDIRECT` to `Coverage.KINDS` in `tests/test_verdict.py:241`.

**Affected files:** `traceract/layers/http_layer.py:148-177`, `traceract/verdict.py:463-470`,
`tests/test_http.py`, `tests/test_verdict.py`.

**Acceptance criteria:**

1. A 302 to `http://example.com:99999/x` and a 302 to `http://[::1` produce a verdict, not a traceback.
2. The offending URL appears in the verdict/`--details`.
3. A next step is offered (e.g., "fix the redirect target").
4. `Coverage.KINDS` includes `BAD_REDIRECT`.

---

### B2. Trailing-dot hostnames produce a false `HOSTNAME_MISMATCH` — High

**Status:** Confirmed with a real site and with a local certificate.

`parse_target` keeps the trailing dot in `Target.host` (`target.py:40`). That host is then used for SNI and
hostname verification (`tls_layer.py:140`) and for the `Host` header (`http_layer.py:78`). OpenSSL treats
`www.python.org.` as a different name from `www.python.org`; browsers normalize it.

Reproduction:

```text
> trace "https://www.python.org." --no-anim --timeout 5
TLS   FAIL   9.2 ms   HOSTNAME_MISMATCH: certificate is valid, but not for ...
| BROKE AT TLS
| Certificate is not valid for this hostname

> curl.exe -sS -o NUL -w "%{http_code} %{ssl_verify_result}`n" "https://www.python.org."
200 0
```

The tool's own SAN matcher strips the dot (`tls_layer.py:65`) and reports `san_matches_host: True`, while
OpenSSL rejects the name. Local-cert probe: `localhost.` → `HOSTNAME_MISMATCH`, `san_matches_host: True`,
server SNI received `localhost.`.

**Impact:** a valid URL form that works in every browser is reported as a broken site. This is exactly the
class of false diagnosis a diagnostic tool must avoid.

**Fix:** normalize `host = host.rstrip(".")` in `parse_target` after `parts.hostname` (keep `original` for
display). Apply the same normalization to the SNI/Host values, and add tests for trailing-dot hosts.

**Affected files:** `traceract/target.py:40-64`, `traceract/layers/tls_layer.py:139-140`,
`traceract/layers/http_layer.py:78`, `tests/test_target.py`, `tests/test_tls.py`.

**Acceptance criteria:**

1. `trace "https://www.python.org."` succeeds (TLS OK, HTTP 200) and matches curl.
2. `Target.host` has no trailing dot; `Target.original` still shows what the user typed.
3. SNI and `Host` contain the normalized name.
4. Existing IPv6 and punycode tests still pass.

---

### B3. Cookie values can leak into headers and reports — High (privacy)

**Status:** Confirmed. Directly violates the invariant "Cookie values must never be stored, rendered, or
serialized to JSON/markdown."

`parse_set_cookie` splits the header on every `;` (`http_layer.py:38`) and hides only `parts[0]`'s value
(`:42`). Anything after a semicolon **inside a quoted or malformed value** is treated as an attribute and
written to `safe_raw` unredacted, then copied into `headers` (`http_layer.py:90-91`).

Probe:

```text
sess="abc; session=SECRET"; Secure; HttpOnly
  -> raw = sess=<4 chars hidden>; session=SECRET"; Secure; HttpOnly
  -> leaked SECRET: True

tok=abc; session=SECRET; Path=/
  -> raw = tok=<3 chars hidden>; session=SECRET; Path=/
  -> leaked SECRET: True
```

RFC 6265 cookie values cannot legally contain `;`, but real servers do send such values; the parser must
not leak them regardless. The wrong "N chars hidden" count is also visible.

**Impact:** session tokens can land in `--report` JSON and `--md` output, which the README says are safe to
share.

**Fix:** tokenize `Set-Cookie` properly (quoted-string aware), redact the **entire** value of the cookie
pair, and expose only known attributes (`Secure`, `HttpOnly`, `SameSite`, `Path`, `Domain`, `Max-Age`,
`Expires`) as parsed metadata. Add tests with `;`, quotes, empty values, and duplicate `Set-Cookie`
headers.

**Affected files:** `traceract/layers/http_layer.py:37-51`, `:88-91`, `tests/test_http.py:91-115`.

**Acceptance criteria:**

1. `SECRET` is absent from `cookies[*].raw`, `headers`, JSON, and Markdown for both probe values.
2. Only names and flags are stored/rendered.
3. Existing cookie tests (duplicate headers, flags, `SameSite`, no `_orig`) still pass.

---

### B4. ANSI/OSC terminal injection from server-controlled headers — High (security)

**Status:** Confirmed.

`render.render_result` wraps every line in Rich's `escape` (`render.py:128`), but `escape` escapes only
Rich markup, not control characters. A `Location`, `Server`, `Via`, or `X-Cache` value containing
`ESC ] 8 ; ; ... BEL` reaches the terminal raw. The Markdown report writes header values into backticks
without sanitization (`report.py:90-93`).

Probe:

```text
location: http://ok/\x1b]8;;http://evilclick     <- raw OSC 8 hyperlink
raw ESC present in rendered output: False
OSC present: True
raw ESC in markdown: True
```

**Impact:** a malicious or compromised origin can spoof hyperlinks, change the window title, move the
cursor, or exploit terminal-emulator bugs; reports can carry control sequences into editors/viewers.

**Fix:** a single `sanitize_text()` at the output boundary (strip/replace C0/C1 except `\n`/`\t`, or render
as visible `\x1b` escapes) applied in `render.py`, `ui.py`, and `report.py`. Add a test with `\x1b[2J` and
OSC 8 in `Server`/`Location`.

**Affected files:** `traceract/render.py:128`, `traceract/ui.py:287`, `traceract/report.py:90-96`, new
`tests/test_security.py`.

**Acceptance criteria:**

1. `\x1b[2J` and OSC 8 never appear raw in terminal output or Markdown/JSON.
2. Normal text, UTF-8, and Rich markup still render correctly.
3. The sanitizer is applied to every server-controlled field (headers, URLs, cookie names/flags, verdict
   notes).

---

### B5. Per-layer timings are not layer wall times; `--timeout` is per operation, not per layer — High

**Status:** Confirmed by measurement and code inspection.

| Layer | Measured wall | Reported `duration_ms` | Cause |
|---|---|---|---|
| DNS | 804 ms (timeout 0.5) | 2.73 ms | A/AAAA measured (`dns_layer.py:161`); NS walk (`:174-178`) excluded from `duration_ms` (`:193`, `:199`); each NS query gets its own `lifetime` (`:151-152`) |
| TCP | 600 ms | 1.0 ms | connects to **all** addresses after the first success (`tcp_layer.py:67`), but `duration_ms` is time until first success (`:88`) |
| HTTP | 510 ms (302 → dead target) | 9.17 ms | `finish()` sums only hops that have `total_ms` (`http_layer.py:144-145`); the failed redirect hop is excluded |
| TLS | pass 2 runs but is not counted | `hs_ms` from pass 1 | returns `duration_ms=hs_ms` at `tls_layer.py:203`, `:208`, `:217` |

Consequences:

- `--timeout 5` can produce a ~40 s run on a host with 8 addresses, or 20–35 s for DNS with 4–6 labels.
- The header/result box uses wall clock (`ui.elapsed_ms`, `ui.py:232-234`), while the table and JSON show
  much smaller per-layer numbers; "one consistent total time" is true only for the box.
- A user diagnosing a slow request is given incorrect per-layer timings.

**Fix:** introduce an explicit per-layer deadline and record `start/end` for each layer; stop TCP once the
first address succeeds (or race addresses, see Stage 16); cap the NS walk by the remaining budget; include
pass 2 in TLS duration. Until then, document "per operation, not per layer" and show both `elapsed` and
`reported` where they differ.

**Affected files:** `dns_layer.py:151-199`, `tcp_layer.py:58-94`, `tls_layer.py:170-218`,
`http_layer.py:139-146`, `pipeline.py`, `ui.py`, `report.py`.

**Acceptance criteria:**

1. Each layer's `duration_ms` is its real wall time (within a small tolerance).
2. A 4-address host with one dead address completes near the timeout budget, not 4× it.
3. DNS NS lookups are bounded by the remaining layer budget.
4. UI/JSON/Markdown show the same timing semantics.

> **Resolved in Stage 14 (2026-12-15).** Implementation and evidence in
> [`stage-14-status.md`](stage-14-status.md#b5--real-layer-durations--per-layer-deadline):
> - Every layer now derives one `deadline = start + timeout`; each DNS query, TCP connect, TLS handshake,
>   verify retry and HTTP hop gets only the remaining budget. Durations are `perf_counter` wall times.
> - DNS includes the NS walk; TCP stops at the first successful address (`untried` lists the rest);
>   TLS includes pass 1 + pass 2; HTTP includes a failed redirect hop (`total_ms` on the hop).
> - `--timeout` is now one shared budget per layer; before this stage it was per operation (per DNS query/NS
>   label, per TCP address, per TLS handshake, per HTTP hop) even though the README called it per-layer. A full
>   run is not strictly capped at 4×: redirect-host `getaddrinfo` has no portable stdlib timeout, and setup
>   (TLS context, DNS resolver) runs outside the timer. JSON changes: DNS `resolve_ms` added, TCP `untried`
>   added and `total_all_ips_ms` removed, HTTP failed-hop `total_ms` added. No CLI flags or exit codes changed.
> - Deadlines are cooperative rather than a watchdog. Blocking OS calls and setup can overrun or be omitted
>   from `duration_ms` (tests allow 80–250 ms jitter; a slow resolver can take longer). Parallel DNS/TCP remains
>   Stage 16. POSIX and a wheel rebuild were not run in this session (packaging untouched).

---

### B6. Invalid CLI input and report-write failures produce tracebacks — Medium/High

**Status:** Confirmed.

| Input | Result |
|---|---|
| `--timeout -1` | `ValueError: Timeout value out of range` traceback, exit 1 |
| `--timeout nan` | `ValueError: Invalid value NaN (not a number)` traceback |
| `--timeout 0` | `BlockingIOError: [WinError 10035] ...`; verdict "TCP connect failed (ERROR)" (misleading) |
| `--report <directory>` | `PermissionError` traceback **after** a successful trace, exit 1 |
| `--md <unwritable>` | same |

The README promises clean errors and exit code `2` for bad input (`README.md:41`); argparse accepts these
values (`cli.py:25`), and the writes are unguarded (`cli.py:87-97`).

**Fix:** a `positive_timeout()` argparse type (finite, `0 < t <= 300`), `try/except OSError` around both
writes with `trace: error: ...` and a non-zero exit, and a top-level `except Exception` that prints a clean
internal-error message. Add CLI tests.

**Affected files:** `traceract/cli.py:22-32`, `:35-99`, new `tests/test_cli.py`.

**Acceptance criteria:**

1. Invalid timeouts produce a clean `trace: error: ...` and the documented exit code.
2. `--timeout 0` is rejected as invalid, not misdiagnosed as a network error.
3. Report/Markdown write failures print a clean error and do not print a traceback.
4. A successful trace still exits `0`; a failed layer still exits `1`.

---

## C. High-priority accuracy / robustness improvements

These are confirmed gaps or design limitations that are not part of the six Stage 14 fixes. All of them are
resolved in Stage 15 unless the individual finding says otherwise; each section keeps the original reproduction
and ends with the implemented decision.

### C1. TLS verdict can disagree with browsers; no chain visibility, no `--cafile`

**Observed, not deterministic:** on the first run of this audit, `trace example.com` reported
`BROKE AT TLS` / `UNTRUSTED_ISSUER` (code 20) while `curl` and `openssl` verified OK. A repeat run minutes
later succeeded with the same leaf certificate (same serial). The served chain was complete (4 certs), and
the difference was in Python/Windows-store chain building. The exact store state was not stable enough to
call this a permanent code bug.

Design gaps that remain:

- `tls_layer` verifies only against `ssl.create_default_context()` / the local store; it cannot show the
  served chain (leaf-only on Python 3.12, `tls_layer.py:15`), so "missing intermediate" is not verifiable
  from the tool's own data.
- There is **no CLI `--cafile`**, although `tls_layer.run(cafile=...)` and `http_layer.run(cafile=...)`
  already support it.
- The box headline is "BROKE AT TLS" even when the cause may be "this client cannot build the chain; a
  browser may still work". The detailed verdict (`verdict.py:211-219`) is more honest than the box.

**Recommendation:** expose `--cafile`; on verify codes 20/21, retry with a bundled Mozilla CA file (or the
user's bundle) and, if it passes, report "chain valid with the public bundle; the local trust store cannot
build it" at medium confidence; use `SSLSocket.get_unverified_chain()` on Python 3.13+ when available to
show the chain; phrase the headline as "TLS verification failed for this client" and add "compare with a
browser" to next checks.

**Affected files:** `traceract/layers/tls_layer.py`, `traceract/cli.py`, `traceract/verdict.py:211-219`,
`README.md`, `tests/test_tls.py`.

> **Resolved in Stage 15 (2026-12-16).** `--cafile FILE` is now a CLI option (a missing file is exit 2 with a
> clean message) and is passed to the TLS and HTTP layers only. On verify codes 20/21 without `--cafile`, if the
> optional `certifi` bundle is importable, one extra handshake tests it and records `public_bundle_ok`; the verdict
> then separates "the served chain is fine" from "this machine's trust store cannot build it" at medium confidence,
> and the headline is "TLS verification failed for this client" with a browser comparison and `--cafile` in the next
> checks. On Python 3.13+ the served chain is shown via `get_unverified_chain()`; on 3.12 `chain_api` is false and
> the output says the chain is unavailable instead of implying it is complete. No insecure-TLS switch was added.
> The original observation was environment-dependent and was not reproduced in this session. See
> `stage-15-status.md` §4 (C1).
>
> **Remediation after independent review (2026-12-17).** The initial `--cafile` validation only checked that the
> file existed: an empty, malformed or non-PEM bundle reached `ssl.create_default_context(cafile=...)` inside the
> layers and escaped as `ssl.SSLError`, which the CLI reported as an internal bug (exit 1). `--cafile` is now
> validated by `tls_layer.check_cafile()` (which calls `tls_layer.load_verify_context()`) when options are parsed,
> so a missing/empty/unreadable/non-PEM file is a clean `trace: error: argument --cafile: ...` with exit 2 naming
> the file. The layers still guard the same path for direct API callers and return a normal `BAD_CAFILE` failure
> (with its own verdict in `tls` and `http`), never a traceback and never a silent fallback to the system store.
> Verify-on contexts stay `check_hostname=True`; invalid bundles are rejected, not ignored. Tests:
> `tests.test_tls.TlsTests.test_unusable_cafile_is_a_clean_layer_error_not_a_crash`,
> `test_check_cafile_accepts_a_real_bundle_and_rejects_a_bad_one`, `test_unreadable_cafile_is_a_clean_error`,
> `tests.test_http.HttpsTests.test_unusable_cafile_is_a_layer_error_not_a_crash`,
> `tests.test_cli.CliTests.test_unusable_cafile_content_is_a_clean_input_error`,
> `tests.test_verdict.BadCafileVerdictTests`, `tests.test_verdict.Coverage` (`BAD_CAFILE`).

### C2. 3xx without `Location`, or with an unsupported scheme, is reported as "ALL GOOD"

Confirmed: a `301` with no `Location` produces `All layers OK: final response 301 Moved` (confidence
`None`); a `302` to `ftp://` produces the same with a warning. `http_layer.py:165` requires `loc`, and
`:182` only treats `>= 400` as failure.

**Fix:** classify a redirect status without a usable `Location` as `BAD_REDIRECT`/`UNFOLLOWED_REDIRECT`
(or at least add a prominent note; do not call it "ALL GOOD").
**Affected files:** `http_layer.py:164-184`, `verdict.py:447-470`, `tests/test_http.py`.

> **Resolved in Stage 14 as part of B1 (2026-12-15).** Decision, implemented and tested:
> - `301/302/303/307/308` + usable `Location` -> followed (behaviour unchanged).
> - `301/302/303/307/308` with a missing, empty or whitespace-only `Location` -> `BAD_REDIRECT`
>   (high confidence). The response URL and the status are both in the verdict, exit code `1`.
> - `Location` that cannot be parsed or cannot be traced (out-of-range port, broken IPv6, no host) or uses a
>   scheme other than `http`/`https` -> `BAD_REDIRECT` with the offending target and the redirecting hop.
> - `300/304/305/306` -> `UNFOLLOWED_REDIRECT` (medium confidence): not followed by design, but no longer
>   reported as "ALL GOOD".
>
> No `3xx` can produce an "ALL GOOD" verdict any more. See `stage-14-status.md` §1 and README "Limits".

### C3. Skipped-DNS reason is wrong for IP targets

Confirmed: `verdict._ran_summary` prints `DNS skipped (plain http, no TLS)` for every skipped layer
(`verdict.py:517-518`), including an IP target where the real reason is "already an IP address".
`ui.explain_layer` already gets it right (`ui.py:85-86`). The wrong sentence also appears in `--md`
reports.

**Fix:** use `data["reason"]` from the layer when present, with a per-layer fallback.
**Affected files:** `verdict.py:509-521`, `tests/test_verdict.py`, `tests/test_ui.py`.

> **Resolved in Stage 15 (2026-12-16).** `_strip()` carries each skipped layer's `data["reason"]`; the verdict
> prints `DNS skipped: <reason>` with the fallback "not needed on this path", and the Markdown layer table uses the
> same reason (no more "1 address(es)" for an IP target). Tests: `tests.test_verdict`, `tests.test_path_report`.

### C4. `sni_sent` is false for IP literals (and `host_is_ip` is unused)

Confirmed: for `https://127.0.0.1:...`, the result says `sni_sent: 127.0.0.1` and `--details` prints
`sni 127.0.0.1`, while the TLS server callback saw `None` (no SNI). `_handshake` accepts `host_is_ip`
(`tls_layer.py:132`) but never uses it; the comment at `:139` claims SNI is not sent for IPs, but the code
relies on Python's implicit behaviour.

**Fix (corrected 2026-12-17):** keep passing the target host as `server_hostname` for IP literals too (OpenSSL
already sends no SNI for an IP address, and `server_hostname=None` breaks `check_hostname=True` contexts with
`ValueError`); set `sni_sent` to `None` and render "none (IP target)". Do **not** pass `server_hostname=None` for
IP literals.
**Affected files:** `tls_layer.py:132-150`, `:186`, `render.py:61`, `http_layer.py`, tests.

> **Resolved in Stage 15 (2026-12-16, corrected 2026-12-17).** The original fix passed
> `server_hostname=None` for IP literals. That was wrong: with `check_hostname=True` (all verifying contexts)
> Python raises `ValueError: check_hostname requires server_hostname`, so IP-literal HTTPS targets could not
> verify a valid IP-SAN certificate at all (TLS reported `VERIFY_INCONCLUSIVE` "network problem"; HTTP reported
> a raw `ValueError`). Passing `None` was also unnecessary for the SNI goal: CPython/OpenSSL already send no SNI
> extension for an IP address.
>
> The corrected fix (`tls_layer.server_name()`, used by both `tls_layer._handshake` and `http_layer._fetch`) passes
> the **IP literal itself** as `server_hostname` (an IPv6 zone id is stripped, since the zone is local routing,
> not certificate identity). `check_hostname` stays enabled and the certificate is verified against its IP SAN
> (`X509_VERIFY_PARAM_set1_ip_asc`); no SNI is sent (RFC 6066) and the server-side callback sees `None`;
> `sni_sent` is `None` and `--details` prints `sni none (IP target)`. The C1 public-bundle retry uses the same
> handshake, so it works for IP targets too. DNS hostnames (including trailing-dot normalization) still send SNI.
> Tests: `tests.test_tls.TlsTests.test_ip_literal_verifies_its_ip_san`,
> `test_ip_literal_sends_no_sni_and_reports_none` (now asserts `HOSTNAME_MISMATCH`, not a network verdict),
> `test_public_bundle_fallback_also_verifies_ip_targets`, `tests.test_tls.ServerNameTests`,
> `tests.test_http.HttpsTests.test_https_to_an_ip_literal_verifies_its_ip_san`. See `stage-15-status.md` §4 (C4).

### C5. Signature loader crashes on malformed YAML and on `http.body` without `regex`

Confirmed:

- non-UTF-8 YAML → `UnicodeDecodeError` (`engine.py:73`; only `yaml.YAMLError` is caught);
- `role: [cdn]` → `TypeError: unhashable type: 'list'` (`:79-80`);
- `confidence: [high]` → `TypeError` (`:57-58`);
- `name: 1` → `TypeError: first argument must be string` (`:57`);
- `http.body` without `regex` → `KeyError: 'regex'` at `engine.py:134`;
- `component: 5` is accepted silently.

The CLI only catches `SignatureError` (`cli.py:65-68`), so these become tracebacks. A malformed signature
should be a clean `SignatureError` naming the file.

**Fix:** validate types (`component`/`role`/`name`/`regex` strings, `rules` list), require `regex` for
`http.body`, catch `UnicodeDecodeError` and wrap it, add `tests/test_engine.py`.
**Affected files:** `engine.py:42-83`, `cli.py:64-68`, `tests/test_engine.py`.

> **Resolved in Stage 15 (2026-12-16).** The loader now raises `SignatureError` naming the file for: non-UTF-8
> bytes, a non-mapping document, a non-string/empty `component`, non-list/empty `rules`, list-typed
> `source`/`confidence`/`seen`/`role`, non-string `name`/`regex`, and `http.body` without `regex`. Tests live in
> `tests/test_detect.py` (`SignatureFileTests`) next to the existing signature tests.

### C6. IPv6 report heading is malformed and the query is dropped

Confirmed: `to_markdown` builds `target.scheme://target.host:port...` by hand (`report.py:48`), so
`http://[::1]:8080/a?token=SECRET` becomes `# traceract report: http://::1:8080/a`. `Target.url`
(`models.py:26-28`) already does this correctly with brackets. The query is silently dropped
(privacy-friendly, but inconsistent with JSON/hop URLs; decide and document).

**Fix:** use `target.url` (or `Target.authority`) in the heading; add an IPv6 report test.
**Affected files:** `report.py:45-49`, `tests/test_path_report.py`.

> **Resolved in Stage 15 (2026-12-16).** The heading is built from `Target.authority`, so
> `http://[::1]:8080/a` renders correctly. The query string is deliberately left out of the heading; it stays in the
> JSON `target.query` and in hop URLs, and README "Privacy" documents this.

### C7. `--report` JSON stores credentials from the URL

Confirmed: `Target.original` is `raw.strip()` (`target.py:67`) and is serialized (`cli.py:94`), so
`trace https://user:secret@example.com` writes `user:secret` to disk. The tool never uses those
credentials. The README warns about tokens in redirect URLs (`README.md:197`) but not about userinfo.

**Fix:** strip or redact userinfo in `original` (keep `scheme/host/port/path/query`), or document it
explicitly; add a test.
**Affected files:** `target.py:66-75`, `report.py`, `README.md`.

> **Resolved in Stage 15 (2026-12-16).** Userinfo is removed from `Target.original` (scheme/host/port/path/query are
> unchanged) and therefore from the JSON `target` and the Markdown heading; the tool never used those credentials.
> End-to-end tests assert `secret` is absent from stdout, JSON and Markdown. Redirect URLs are still kept as-is and
> documented.

### C8. IPv6 edge cases fail on Windows

Confirmed:

- `https://[fe80::1%25eth0]/` parses and is labelled IPv6, but TCP gets
  `gaierror: [Errno 11001] getaddrinfo failed` because `%25` is not decoded to `%` for the socket
  (`target.py:40`, `tcp_layer.py:44`).
- `http://[::ffff:127.0.0.1]:port/` parses, but `connect` fails with
  `OSError: [WinError 10049] ... not valid in its context` on Windows because `::ffff:` is forced to
  `AF_INET6` (`tcp_layer.py:44`).

**Fix:** normalize `%25` → `%`, detect IPv4-mapped addresses and use `AF_INET`, or use
`socket.getaddrinfo` for all connects.
**Affected files:** `target.py`, `tcp_layer.py`, `tls_layer.py:134`, `http_layer.py:69`.

> **Resolved in Stage 15 (2026-12-16).** `parse_target` decodes an RFC 6874 `%25` zone id for the socket while
> `Target.host` keeps the decoded form used by all layers. Address family selection is centralized in
> `tcp_layer.socket_address()`: IPv4-mapped IPv6 connects as IPv4, scoped IPv6 stays `AF_INET6`. TLS and HTTP
> (including redirect hops) use the same helper.

### C9. Next-step commands are Windows-only

`verdict.py` hardcodes `Resolve-DnsName`, `tracert`, `curl.exe`, and `(WSL)` (`:87`, `:96`, `:104`, `:147`,
`:154`, `:320`, `:429`). On Linux/macOS this is wrong for a pip-installable tool.

**Fix:** generate commands from `sys.platform` (or provide both variants in one line).
**Affected files:** `verdict.py`, tests.

> **Resolved in Stage 15 (2026-12-16).** All next-step commands come from helpers that read `sys.platform`:
> Windows gets `Resolve-DnsName`, `tracert`, `curl.exe`; Linux/macOS get `dig`, `traceroute`, `curl`. Tests patch
> the platform and assert that neither set leaks into the other. The `(WSL)` shorthand is gone.

### C10. Gzip/brotli bodies become mojibake snippets

`_snippet` checks only `Content-Type` (`http_layer.py:54-58`); if a server ignores
`Accept-Encoding: identity` and returns `Content-Encoding: gzip`, the gzip bytes are decoded as UTF-8 with
replacement.

**Fix:** if `Content-Encoding` is `gzip`/`deflate`, decompress with stdlib `gzip`/`zlib`; otherwise skip
the snippet and note it.
**Affected files:** `http_layer.py:92-104`, tests.

> **Resolved in Stage 15 (2026-12-16).** `gzip` (and `x-gzip`) and both zlib-wrapped and raw `deflate` are decoded
> before UTF-8, capped with `decompressobj(..., max_length)` at the existing 2 KB limit so a decompression bomb is
> bounded. Unknown encodings (for example `br`) skip the snippet and record a `body_note` that is shown in
> `--details` and the Markdown report.

### C11. Redirect-target timeouts are not labelled as redirect failures

`verdict._http` labels `REFUSED`/`UNREACHABLE`/`HANDSHAKE_FAILED` as "failed while following a redirect"
(`verdict.py:466-469`), but `TIMEOUT`/`RESET`/`EMPTY_RESPONSE` after a redirect use the generic first-hop
text. Add a `len(hops) > 1` check and a "the redirect target ..." sentence.
**Affected files:** `verdict.py:416-470`, `tests/test_verdict.py`.

> **Resolved in Stage 15 (2026-12-16).** `TIMEOUT`/`RESET`/`EMPTY_RESPONSE` after an answered hop now say "redirect
> target" and explain that the first hop answered. A first-hop failure is no longer labelled "while following a
> redirect"; it gets its own "first hop failed before an HTTP response" wording.

### C12. `parse_target` accepts hosts with spaces and other invalid characters

Confirmed: `https://exa mple.com` → host `exa mple.com`, then DNS queries `exa\032mple.com.` (dnspython
encodes the space). Browsers reject this.

**Fix:** validate host characters (or at least reject whitespace/control chars) and normalize IDNA
consistently.
**Affected files:** `target.py:40-64`, `tests/test_target.py`.

> **Resolved in Stage 15 (2026-12-16).** `parse_target` rejects whitespace and C0/C1 control characters (including
> ESC and DEL) with a clean `TargetError` that the CLI prints with exit 2. Full IDNA label validation was not added:
> clearly invalid labels still fall through to DNS, but they can no longer inject spaces or terminal control bytes.

---

## D. Medium-priority improvements

### D1. Duplicated knowledge that already drifts

- `_ms()` ×4: `dns_layer.py:46`, `tcp_layer.py:39`, `tls_layer.py:49`, `http_layer.py:33`.
- "Interesting headers" ×2: `render.py:80-81` and `report.py:91-92` (contents already differ).
- Role registries ×4: `engine.ROLES`, `ui.ROLE_WORDS`, `path._TIERS`, `verdict._EDGE_ROLES`; tests check
  `ROLE_WORDS` coverage (`tests/test_ui.py:109`) but not `_EDGE_ROLES`/`_TIERS`.
- Two URL builders (`models.Target.url` vs `report.py:48`) — already a bug (C6).
- Two skip-reason renderers (`ui.py:85-86` vs `verdict.py:517-518`) — already a bug (C3).
- Two layer summarisers (`ui.explain_layer` vs `report._layer_detail`) with different handling of skipped
  DNS.

**Fix:** one `utils.ms_since()`, one `INTERESTING_HEADERS` constant, one `ROLES` registry with derived
`ROLE_WORDS`/`TIERS`, one `describe_layer()` used by both UI and Markdown.

### D2. Docs are slightly ahead of the code

- `README.md:210` says "one TLS handshake (plus one verifying handshake)"; the HTTP layer performs a
  **third** handshake (`http_layer.py:71` + `:78`).
- `README.md:35` says "per-layer timeout"; it is per DNS query / per IP / per handshake / per socket read
  (B5).
- `README.md:196` says cookie values are never stored; false for the `;` case (B3).
- `AGENTS.md` "one consistent total time" is true only for the header/box, not the layer table (B5).

> **2026-12-16 note:** the README/AGENTS drift listed here was reconciled in Stage 14 (B5) and again in the
> Stage 15 documentation sync. The original finding is kept as history.

### D3. Report detail for skipped DNS

`report._layer_detail` (`report.py:28-32`) does not check `skipped`, so an IP target shows
`1 address(es)` instead of "skipped: already an IP address".

### D4. Version and command identity

- `pyproject.toml` version `0.1.0`; `USER_AGENT` hardcodes `traceract/0.1` (`http_layer.py:29`); no
  `traceract.__version__`; no `--version` flag.
- The console command is `trace`, which is generic and can collide with existing tools; `python -m
  traceract` remains. Adding a `traceract` console-script alias is a cheap backward-compatibility measure
  for anyone who installed before the rename.

### D5. Signature coverage gaps (data-only, low risk)

Current coverage: Akamai, AWS ALB, Cloudflare, CloudFront, Fastly, firewall, Imperva, nginx, Sucuri,
Varnish. Missing high-value components: Azure Front Door/App Gateway, Google Cloud CDN/GFE, Envoy,
HAProxy, Traefik, IIS, Apache, Caddy, Vercel, Netlify, GitHub Pages, Cloudflare `cf-mitigated`
(challenge vs block), Fastly `x-cache`/`x-served-by` variants, Akamai `Server-Timing`. Because vendors are
data, this is additive and does not touch code.

### D6. Packaging / OSS metadata

- No `LICENSE`, `authors`, `urls`, `classifiers`, `keywords`, or `license` in `pyproject.toml`.
- No CI despite the strong test suite; no `py.typed` (fine if not claiming typing).
- `.gitignore` ignores **all** `*.json` (could hide fixtures) and `report*.md`, while `report-cf.md` and
  `report-python.md` are tracked samples.
- Wheel is correct: all 10 YAMLs plus `[console_scripts] trace = traceract.cli:main`.

### D7. Test gaps (the suite passes, but these are untested)

Missing cases: malformed/absent `Location`, unsupported redirect scheme, quoted/semicolon cookies, IPv6
HTTP end-to-end, `--timeout` invalid/zero, report-write failure, control-character sanitization,
trailing-dot hosts, `http.body` without `regex`, non-UTF-8 YAML, gzip body, redirect-target timeout
duration, userinfo in JSON, scoped/IPv4-mapped IPv6, and platform-specific next-step text.

### D8. Minor performance / polish

- `load_signatures()` re-reads 10 YAML files on every run; negligible now, but caching (module-level
  `lru_cache`) is trivial and makes future signature growth cheap.
- `cryptography`/`rich` imports are eager; startup is fine (<200 ms), no action needed.
- `http_layer` re-resolves redirect targets with the system resolver (documented), which bypasses the
  diagnostic DNS layer; consider recording that hop's resolver result or at least warning when it differs.

---

## E. Low-priority / polish

- `tls_layer.parse_cert` uses the private `cert.signature_algorithm_oid._name` (`tls_layer.py:112`);
  prefer `cert.signature_hash_algorithm.name` or the public OID string.
- `parse_set_cookie` does not parse quoted values; even after B3, its attribute handling for
  `Expires=Wed, 21 Oct ...` is ad hoc.
- `http_layer.finish` uses `total or _ms(started)` (`:145`), which masks a legitimate zero total and
  contributes to B5.
- `report.to_markdown` does not mention that `body_snippet` is stored in the JSON report (the README only
  warns about redirect URLs).
- `http_layer` does not set a cookie jar or `Accept-Language`/`Referer`; documented as a browser
  difference, but worth restating in the verdict for WAF 403s.
- `parse_target` error messages are inconsistent: `invalid port 0` vs
  `cannot parse ... Port out of range 0-65535` for the same class of input.
- `report._cell` escapes `|` and newlines but not backticks; a `Location` containing a backtick can break
  the inline code span (and control chars, see B4).
- `ui.in_front_rows` truncates the "why" to 58 chars with a hard slice; display width may overflow for
  wide characters.
- Broken pipe handling (`trace ... | head`) is not guarded; Rich may print a `BrokenPipeError` on exit.
  Add `try/except BrokenPipeError` in `cli.main`.

---

## F. Security and privacy concerns

### F1. Terminal/report control-character injection — High

See B4. Server-controlled headers and URLs are rendered with Rich `escape` (markup only) and written to
Markdown unchanged. Apply sanitization at all three boundaries (`render.py`, `ui.py`, `report.py`) and add
a regression test with `\x1b[2J` and OSC 8.

### F2. Cookie value leak — High

See B3. Fix the parser; add tests asserting `SECRET` never appears in `hop["cookies"][*]["raw"]`,
`hop["headers"]`, JSON, or Markdown for `sess="a; session=SECRET"`, `tok=a; session=SECRET`, and duplicate
`Set-Cookie` headers.

### F3. Tokens, credentials, and bodies in reports — Medium

- `Target.original` can contain `user:password` (C7); `target.query` can contain tokens; redirect URLs can
  contain tokens (documented in `report.py:100-101`).
- `body_snippet` is written to JSON and may contain API tokens/HTML; the README's cookie warning does not
  cover bodies.
- Keep the raw data (that is the tool's value), but add a "contains secrets: review before sharing"
  warning to the JSON writer and README; redact userinfo; optionally add `--redact` later.

### F4. Redirects to internal/metadata endpoints — Low

`http_layer` follows `http(s)` redirects to any host, including `169.254.169.254`, `localhost`, and RFC
1918 addresses. This is normal browser behaviour and the tool is user-invoked, but for a diagnostic tool it
is worth a warning (not a silent block). Record the target and warn when it is private/loopback/link-local.

### F5. Report file permissions — Low

`--report`/`--md` use `open(..., "w")` with default permissions (`cli.py:88,93`). On POSIX, a report
containing tokens/bodies is readable per umask; consider `0o600` or a post-write `chmod` (and document that
Windows ACLs apply instead).

### F6. What is already good

- No `--insecure`; TLS verification is on by default.
- No cookie values stored in the normal path; `_orig` is stripped (`http_layer.py:102`).
- `yaml.safe_load` (no arbitrary object construction); no `eval`, no `pickle`, no shell invocation.
- HTTP request headers are fixed; user input cannot inject CRLF through the `Host` header in practice
  (`urlsplit` strips `\r\n\t`), though host validation should still be added (C12).
- The custom UA is honest and the README warns about WAF differences.

---

## G. Roadmap and exact files

### G1. Staged plan

**Stage 14 — correctness hardening (P0/P1, ~1–2 days)**
1. Trailing-dot normalization (B2) — smallest fix, biggest visible accuracy win.
2. Safe redirect parsing + `BAD_REDIRECT` kind (B1).
3. Cookie parser/redaction (B3).
4. Output sanitization (B4).
5. Duration accounting + TCP stop-after-first-success (B5, partial).
6. CLI validation and guarded file writes (B6).

**Stage 15 — accuracy/communication (P1/P2)** — **IMPLEMENTED, NOT COMMITTED (remediated 2026-12-17, awaiting approval)**
1. TLS `--cafile` (invalid bundle = clean input error, exit 2), optional bundled CA fallback, chain display on
   3.13+, honest headline (C1).
2. ~~3xx/unsupported-scheme handling (C2).~~ **Resolved in Stage 14 as part of B1.**
3. Skip reason (C3), `sni_sent` (C4; corrected: IP targets keep IP-SAN verification and send no SNI), IPv6
   report heading (C6).
4. Signature loader validation (C5), userinfo redaction (C7).
5. Platform-aware next steps (C9), gzip snippets (C10; stacked encodings reported, not decoded), redirect-timeout
   wording (C11), host validation (C12), IPv6 edge cases (C8).

**Stage 16 — performance (P2, ~2–3 days)**
1. A/AAAA in parallel; NS walk bounded by the layer budget; stop NS walk on NXDOMAIN/timeout.
2. TCP: stop after first success or race addresses (Happy Eyeballs); keep all attempts in `data` for the
   "works on some IPs only" warning.
3. Single TLS handshake reuse for the first HTTP hop (larger refactor; keep the double handshake for the
   certificate verdict).
4. One `utils.ms_since`; one header list; one role registry; one layer summariser (D1).

**Stage 17 — signatures & docs (data-only, ongoing)**
Azure Front Door/Gateway, GCP, Envoy, HAProxy, Traefik, IIS, Apache, Caddy, Vercel, Netlify, Cloudflare
`cf-mitigated`; README/AGENTS corrections (D2).

**Stage 18 — release hygiene (P3)**
LICENSE, classifiers, URLs, `--version`, `traceract` console alias, CI running the existing 209 tests on
Linux/Windows/macOS, and the new tests below.

### G2. File-by-file map

| Change | Files |
|---|---|
| Trailing dot, host validation, IPv6 zone normalization | `traceract/target.py`, `tests/test_target.py` |
| Redirect parsing/classification, cookie parser, gzip, duration | `traceract/layers/http_layer.py`, `tests/test_http.py` |
| TCP stop-on-success / deadline / scoped+mapped IPv6 | `traceract/layers/tcp_layer.py`, `tests/test_tcp.py` |
| NS walk budget, duration | `traceract/layers/dns_layer.py`, `tests/test_dns.py` |
| SNI field, cafile fallback, pass-2 timing, chain | `traceract/layers/tls_layer.py`, `tests/test_tls.py` |
| Skip reason, 3xx/redirect-timeout verdicts, platform commands, TLS wording | `traceract/verdict.py`, `tests/test_verdict.py`, `tests/test_verdict_cloudflare.py` |
| IPv6 heading, shared header list, sanitization, body note | `traceract/report.py`, `tests/test_path_report.py` |
| Sanitization, shared header list, unescaped `why` | `traceract/render.py`, `traceract/ui.py`, `tests/test_ui.py`, `tests/test_security.py` |
| Signature validation, caching | `traceract/detect/engine.py`, `tests/test_engine.py` |
| Timeout validation, guarded writes, `--cafile`, `--version`, top-level guard | `traceract/cli.py`, `tests/test_cli.py` |
| Shared URL/role/ms utilities | `traceract/models.py` (or new `traceract/util.py`), `traceract/path.py`, `traceract/ui.py` |
| Docs | `README.md`, `AGENTS.md` |
| Packaging | `pyproject.toml`, `requirements.txt`, new `LICENSE` |

### G3. Tests to add (each should fail before the fix)

- `tests/test_http.py`: `Location` with bad port / malformed IPv6; 301 without `Location`; 302 to `ftp`;
  cookie with `;`/quotes; gzip body; redirect-target timeout duration; control chars in `Location`.
- `tests/test_target.py`: trailing dot (`www.python.org.`), space in host, `[fe80::1%25eth0]`,
  `[::ffff:127.0.0.1]`.
- `tests/test_tls.py`: trailing-dot host; `sni_sent is None` for IP; `cafile` fallback; pass-2 time
  included.
- `tests/test_engine.py`: non-UTF-8 YAML, list-typed `role`/`confidence`, non-string `name`, `http.body`
  without `regex`.
- `tests/test_cli.py`: `--timeout -1/nan/0`, `--report` to a directory, `--md` unwritable, `--version`,
  `--cafile`, exit codes.
- `tests/test_security.py`: `\x1b[2J` and OSC 8 never reach rendered output/Markdown; no cookie value in
  JSON/Markdown; no userinfo in JSON.
- `tests/test_verdict.py`: skipped-DNS wording; `BAD_REDIRECT` kind in `Coverage.KINDS`; redirect-target
  `TIMEOUT` headline.

### G4. Acceptance criteria (overall)

1. `trace "https://www.python.org."` → TLS OK, HTTP 200, matching curl.
2. A 302 to `http://example.com:99999/` or `http://[::1` → no traceback; a `BAD_REDIRECT` verdict with the
   offending URL and a next step.
3. `Set-Cookie: sess="a; session=SECRET"` → `SECRET` absent from `raw`, `headers`, JSON and Markdown;
   existing cookie tests still pass.
4. Server header/URL with `\x1b[2J`/OSC 8 → absent from terminal output and Markdown (or visibly escaped).
5. `--timeout 5` on a 4-address host with one dead address → run completes near 5 s, not 20 s;
   `duration_ms` reflects the layer's real wall time.
6. `--timeout -1`, `--timeout nan`, `--timeout 0`, `--report <dir>` → clean `trace: error: ...`,
   documented exit code, no traceback.
7. All 209 existing tests plus the new ones pass on Windows and at least one POSIX platform; the wheel
   still contains all signatures and the `trace` entry point.

---

## H. Appendix — raw probe evidence

This appendix preserves the exact observations so a fresh session does not need the original
conversation. Probes ran from `C:\Users\Deigh\AppData\Local\Temp\opencode\` with the repo on `sys.path`;
they are not part of the test suite.

### H.1 Redirect edge cases

```text
/noloc     -> ok: True  kind: None  warnings: []
/ftp       -> ok: True  kind: None  warnings: ['redirect to unsupported scheme, stopped: ftp://example.com/x']
/malformed -> CRASH: ValueError Invalid IPv6 URL
/badport   -> CRASH: ValueError Port out of range 0-65535
```

### H.2 Cookie parsing

```text
ORIG: sess="abc; session=SECRET"; Secure; HttpOnly
  raw -> sess=<4 chars hidden>; session=SECRET"; Secure; HttpOnly
  leaked in raw: True
ORIG: tok=abc; session=SECRET; Path=/
  raw -> tok=<3 chars hidden>; session=SECRET; Path=/
  leaked in raw: True
ORIG: x="a;b"; Secure
  raw -> x=<2 chars hidden>; b"; Secure
  leaked in raw: True
```

### H.3 Timings versus wall clock

```text
DNS : wall_ms 804.2  reported_duration_ms 2.73   (timeout 0.5, NS walk)
TCP : wall_ms 600.5  reported_duration_ms 1.0    (first IP OK, still connects the rest)
HTTP: wall_ms 510.4  reported_duration_ms 9.17   (302 -> non-routable target, timeout 0.5)
hops: [('http://127.0.0.1:PORT/', 302, 9.17, None),
       ('http://10.255.255.1:81/', None, None, 'TIMEOUT')]
```

### H.4 SNI for an IP literal

```text
sni_sent field: 127.0.0.1
server callback saw: [None, None]
```

### H.5 Trailing dot

```text
localhost. -> ok: False kind: HOSTNAME_MISMATCH
              sni_sent: localhost.
              san_match: True
server SNI saw: [None, None, 'localhost.', 'localhost.']

> trace "https://www.python.org." --no-anim --timeout 5
TLS FAIL 9.2 ms HOSTNAME_MISMATCH
> curl.exe ... "https://www.python.org."
200 0
```

### H.6 Report heading

```text
http://[::1]:8080/a?token=SECRET -> '# traceract report: http://::1:8080/a'
https://example.com/a?token=SECRET -> '# traceract report: https://example.com:443/a'
https://user:pass@example.com/a -> '# traceract report: https://example.com:443/a'
```

### H.7 Verdict wording for a skipped DNS layer

```text
headline: All layers OK: final response 200 OK
why: DNS skipped (plain http, no TLS), TCP connected, TLS skipped (plain http, no TLS), HTTP answered ...
```

### H.8 301 without `Location`

```text
headline: All layers OK: final response 301 Moved
confidence: None
```

### H.9 Signature loader

```text
http.body without regex -> CRASH: KeyError 'regex'
non-UTF-8 YAML          -> CRASH: UnicodeDecodeError ... 0xff ...
role: [cdn]             -> TypeError unhashable type: 'list'
confidence: [high]      -> TypeError unhashable type: 'list'
name: 1                 -> TypeError first argument must be string or compiled pattern
component: 5            -> loaded silently
```

### H.10 CLI failures

```text
--timeout -1  -> ValueError: Timeout value out of range
--timeout nan -> ValueError: Invalid value NaN (not a number)
--timeout 0   -> BlockingIOError: [WinError 10035] ...; verdict "TCP connect failed (ERROR)"
--report <dir> -> PermissionError: [Errno 13] Permission denied: '...'
```

### H.11 Terminal control characters

```text
server/location header containing ESC ] 8 ; ; ... BEL
raw ESC present in rendered output: False
OSC present: True
raw ESC in markdown: True
```

### H.12 TLS observation (transient)

```text
# first run
python verify: SSLCertVerificationError 20 ... unable to get local issuer certificate
curl: 200 0 (verify OK)
openssl s_client: Verify return code: 0 (ok), chain includes 4 certificates

# repeat minutes later
python verify: OK TLSv1.3
trace example.com: TLS OK, ALL GOOD 200 OK
```

### H.13 IPv6 probes

```text
IPv6 global (::1) HTTP: works; Host header: [::1]:PORT
scoped IPv6 [fe80::1%25eth0]: TCP gaierror [Errno 11001] getaddrinfo failed
IPv4-mapped [::ffff:127.0.0.1]: OSError [WinError 10049] ... not valid in its context
```

### H.14 Signatures inventory (39 rules, 10 files)

| File | Component | Role | Rules |
|---|---|---|---|
| `akamai.yaml` | akamai | cdn | 8 |
| `aws-alb.yaml` | aws-alb | load-balancer | 2 |
| `cloudflare.yaml` | cloudflare | cdn | 6 |
| `cloudfront.yaml` | cloudfront | cdn | 6 |
| `fastly.yaml` | fastly | cdn | 4 |
| `firewall.yaml` | firewall | firewall | 2 |
| `imperva.yaml` | imperva | waf | 5 |
| `nginx.yaml` | nginx | reverse-proxy | 1 |
| `sucuri.yaml` | sucuri | waf | 3 |
| `varnish.yaml` | varnish | reverse-proxy | 2 |

---

## I. Document maintenance rules

- **Do not delete findings.** If a finding is fixed, change its status and add a dated note with the commit
  and test result; keep the original description.
- **Do not mark a fix complete** until the regression tests exist and the full suite passes.
- **Record exact commands and results** in the live stage status file
  ([`stage-15-status.md`](stage-15-status.md) for Stage 15), not only in chat.
- **C1 is environment-dependent.** Do not describe it as a deterministic bug without a fresh reproduction.
- **This audit is read-only history.** Implementation decisions should be recorded in the status file and
  `ROADMAP.md`, with links back here.
