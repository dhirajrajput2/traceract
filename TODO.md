# TODO

> Actionable task list. Detailed findings: [`docs/audits/technical-audit.md`](docs/audits/technical-audit.md).
> Live fix state: [`docs/audits/stage-15-status.md`](docs/audits/stage-15-status.md).
> Staged plan: [`ROADMAP.md`](ROADMAP.md).
>
> **Current state:** Stage 15 is implementation-complete (11/11 findings, 338 tests OK, independent-review
> remediation applied 2026-12-17) but **not committed**; commit and push need explicit approval. Do not start
> Stage 16 before that.
>
> Checkbox legend: `[ ]` not started · `[~]` in progress · `[!]` blocked · `[x]` completed.
> Do not check a box unless the change landed **and** its tests passed in a session you can point to.
> Update the live stage status file in the same change set as any completed box.

---

## Stage 14 — Correctness hardening

### B2 — Trailing-dot hostnames (start first)
- [x] `parse_target` strips a single trailing dot from `host` (and any subdomain form) after `parts.hostname`.
- [x] `Target.original` still shows what the user typed, except URL userinfo dropped in Stage 15 (C7).
- [x] SNI and `Host` use the normalized host.
- [x] Tests: `https://www.python.org.`, `http://localhost.:PORT/`, IPv6 unaffected.
- [x] Manual check: `trace "https://www.python.org." --no-anim` matches `curl`.
- [x] Update status file.

### B1 — Safe redirect parsing + `BAD_REDIRECT`
- [x] Move `urlsplit`/`.port`/`urljoin` inside the per-hop `try` in `http_layer.run`.
- [x] Add `BAD_REDIRECT` error kind; append the failed hop with the offending URL.
- [x] Add verdict + next step in `verdict.py`; add `BAD_REDIRECT` to `Coverage.KINDS`.
- [x] Tests: `Location` `http://example.com:99999/x`, `http://[::1`, and empty `Location` (see C2).
- [x] Confirm no traceback and exit code is the documented failure code.
- [x] Update status file.

### C2 (folded into B1)
- [x] 3xx without usable `Location` / unsupported scheme is not “ALL GOOD”.
- [x] Decision documented in `technical-audit.md` §C2, README “Limits”, status file.
- [x] `300/304/305/306` reported as `UNFOLLOWED_REDIRECT` (medium), not followed.
- [x] Tests cover `BAD_REDIRECT` and `UNFOLLOWED_REDIRECT` end to end.

### B3 — Cookie value redaction
- [x] Tokenize `Set-Cookie` with quoted-string awareness.
- [x] Redact the **entire** cookie-pair value, not just up to the first `;`.
- [x] Only expose known attributes (`Secure`, `HttpOnly`, `SameSite`, `Path`, `Domain`, `Max-Age`, `Expires`).
- [x] Tests: `sess="a; session=SECRET"`, `tok=a; session=SECRET`, duplicate `Set-Cookie`, empty value.
- [x] Assert `SECRET` absent from `cookies[*].raw`, `headers`, JSON, and Markdown.
- [x] Keep existing cookie tests green.
- [x] Update status file.

### B4 — Output sanitization
- [x] Add one `sanitize_text()` used by `render.py`, `ui.py`, and `report.py`.
- [x] Strip/replace C0 and C1 control characters except `\n`/`\t` (or render them visibly).
- [x] Cover headers, URLs, cookie names/flags, and verdict text.
- [x] Tests: `\x1b[2J` and OSC 8 in `Server`/`Location` absent from terminal and Markdown.
- [x] Confirm normal UTF-8 and Rich markup still render.
- [x] Update status file.

### B5 — Layer durations + per-layer deadline
- [x] Record each layer’s real `duration_ms` (DNS incl. NS walk, TLS incl. pass 2, HTTP incl. failed hop).
- [x] TCP stops after the first successful address (`attempts` = tried, `untried` = the rest).
- [x] Bound the DNS NS walk by the remaining layer budget.
- [x] Tests: wall-time vs reported duration; 4-address host with one dead address finishes near budget.
- [x] Document per-layer budget semantics and the JSON field changes in README; parallel DNS/TCP stays Stage 16.
- [x] Update status file.

### B6 — CLI validation + guarded writes
- [x] `positive_timeout()` argparse type: finite, `0 < t <= 300`; clean `trace: error: …`.
- [x] `try/except OSError` around `--report` and `--md` writes; no traceback.
- [x] Top-level guard for unexpected exceptions printing a clean internal-error message.
- [x] Keep exit codes: `0` success, `1` traced failure, `2` bad input.
- [x] Tests (`tests/test_cli.py`): `--timeout -1/nan/0`, `--report <dir>`, `--md` unwritable.
- [x] Update status file.

### Stage 14 remediation (independent review)
- [x] F1: `Set-Cookie2` gets the same redaction as `Set-Cookie` (`_is_cookie_header`); end-to-end
      stdout/JSON/markdown test with a distinctive token.
- [x] F2: `_port_for()` separates `None` from `0` and rejects anything outside 1-65535; `BAD_REDIRECT`
      tests for `:0`/`:00`, plus a verdict test proving no "ALL GOOD".
- [x] F4: TLS `_handshake` and HTTP `_fetch` re-read the remaining deadline before connect, handshake and
      request; delayed-connect + delayed-handshake/request regression tests.
- [x] F7: internal-error and `TargetError` messages pass through `sanitize_text`; ESC/BEL/OSC stderr tests.
- [x] Docs: record that `--timeout` was per operation before, is now one shared per-layer budget, is not
      hard-bounded to 4x (`getaddrinfo`), and that TLS/DNS setup is outside `duration_ms`.

### Stage 14 close-out
- [x] All six fixes `COMPLETED` with regression tests.
- [x] Full suite passes; 277 tests, 27.851 s, recorded in the status file.
- [x] Audit acceptance criteria §G4 items 1–6 verified (repro script in this session). Item 7: Windows suite
      passed; POSIX and a wheel rebuild were not run here (packaging untouched, package-data test still green).
- [x] README limits reconciled where Stage 14 changed behaviour (B1/B2/B3/B4/B5/B6).
- [x] Committed and pushed as `6e4763d` (`Fix Stage 14 correctness and security issues`), with explicit approval.

Stage 14 is complete. Durable record: [`docs/audits/stage-14-status.md`](docs/audits/stage-14-status.md).

---

## Stage 15 — Accuracy and communication (implementation complete, awaiting commit approval)

Live state and per-fix record: [`docs/audits/stage-15-status.md`](docs/audits/stage-15-status.md).
- [x] C1: `--cafile` (missing/empty/invalid/unreadable PEM = clean exit-2 input error, no fallback), optional
  public-bundle check on verify codes 20/21, chain display (3.13+), honest TLS headline.
- [x] C2: 3xx without usable `Location` / unsupported scheme is not “ALL GOOD”. (done in Stage 14 as part of B1)
- [x] C3: skipped-layer reason from layer data (IP target says “already an IP address”).
- [x] C4: `sni_sent` is `None` for IP literals; render “none (IP target)”; IP literals still verify against
  their IP SAN (no `server_hostname=None`).
- [x] C5: signature loader validates types/encoding and requires `regex` for `http.body`.
- [x] C6: IPv6 report heading via `Target.authority`; query kept out of the heading (documented).
- [x] C7: userinfo dropped from the serialized target and all reports.
- [x] C8: scoped IPv6 (`%25`) and IPv4-mapped IPv6.
- [x] C9: platform-aware next-step commands.
- [x] C10: gzip/deflate body snippets (bounded, with a note for unknown and stacked encodings).
- [x] C11: redirect-target `TIMEOUT`/`RESET`/`EMPTY_RESPONSE` wording.
- [x] C12: reject hostnames with whitespace/control characters.

Verification: full suite `Ran 338 tests, OK`; `compileall` and `git diff --check` clean. **Not committed or
pushed** — commit requires explicit approval. POSIX and wheel verification were not performed for this stage.

---

## Stage 16 — Performance
- [ ] DNS: A/AAAA in parallel; NS walk bounded and early-stopped.
- [ ] TCP: stop after first success or race addresses (Happy Eyeballs).
- [ ] TLS: reuse one handshake for the first HTTP hop.
- [ ] D1: one `ms_since`, one header list, one role registry, one `describe_layer()`.

---

## Stage 17 — Signatures and docs
- [ ] New signatures: Azure FD/Gateway, GCP, Envoy, HAProxy, Traefik, IIS, Apache, Caddy, Vercel, Netlify,
      GitHub Pages, Cloudflare `cf-mitigated`, Fastly variants, Akamai `Server-Timing`.
- [ ] D2: README/AGENTS corrections (per-layer timeout, third handshake, cookie caveat, total-time claim).
- [ ] D3: `report._layer_detail` respects `skipped`.

---

## Stage 18 — Release hygiene
- [ ] `LICENSE` + metadata (authors, urls, classifiers, keywords, license).
- [ ] Single version source; `--version`; `USER_AGENT` follows it.
- [ ] `traceract` console-script alias beside `trace`.
- [ ] CI on Linux/Windows/macOS running the suite.
- [ ] Review `.gitignore` (`*.json` may hide fixtures).
- [ ] Optional `py.typed` if typing is claimed.

---

## Documentation maintenance
- [ ] Keep `docs/audits/technical-audit.md` complete; append dated notes, never delete findings.
- [ ] Keep `docs/audits/stage-15-status.md` current after every fix; keep the Stage 14 record intact.
- [ ] Keep this file’s checkboxes in sync with the live status file.
