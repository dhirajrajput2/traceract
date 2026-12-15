# TODO

> Actionable task list. Detailed findings: [`docs/audits/technical-audit.md`](docs/audits/technical-audit.md).
> Live fix state: [`docs/audits/stage-14-status.md`](docs/audits/stage-14-status.md).
> Staged plan: [`ROADMAP.md`](ROADMAP.md).
>
> Checkbox legend: `[ ]` not started · `[~]` in progress · `[!]` blocked · `[x]` completed.
> Do not check a box unless the change landed **and** its tests passed in a session you can point to.
> Update `docs/audits/stage-14-status.md` in the same change set as any completed box.

---

## Stage 14 — Correctness hardening

### B2 — Trailing-dot hostnames (start first)
- [ ] `parse_target` strips a single trailing dot from `host` (and any subdomain form) after `parts.hostname`.
- [ ] `Target.original` still shows exactly what the user typed.
- [ ] SNI and `Host` use the normalized host.
- [ ] Tests: `https://www.python.org.`, `http://localhost.:PORT/`, IPv6 unaffected.
- [ ] Manual check: `trace "https://www.python.org." --no-anim` matches `curl`.
- [ ] Update status file.

### B1 — Safe redirect parsing + `BAD_REDIRECT`
- [ ] Move `urlsplit`/`.port`/`urljoin` inside the per-hop `try` in `http_layer.run`.
- [ ] Add `BAD_REDIRECT` error kind; append the failed hop with the offending URL.
- [ ] Add verdict + next step in `verdict.py`; add `BAD_REDIRECT` to `Coverage.KINDS`.
- [ ] Tests: `Location` `http://example.com:99999/x`, `http://[::1`, and empty `Location` (see C2).
- [ ] Confirm no traceback and exit code is the documented failure code.
- [ ] Update status file.

### B3 — Cookie value redaction
- [ ] Tokenize `Set-Cookie` with quoted-string awareness.
- [ ] Redact the **entire** cookie-pair value, not just up to the first `;`.
- [ ] Only expose known attributes (`Secure`, `HttpOnly`, `SameSite`, `Path`, `Domain`, `Max-Age`, `Expires`).
- [ ] Tests: `sess="a; session=SECRET"`, `tok=a; session=SECRET`, duplicate `Set-Cookie`, empty value.
- [ ] Assert `SECRET` absent from `cookies[*].raw`, `headers`, JSON, and Markdown.
- [ ] Keep existing cookie tests green.
- [ ] Update status file.

### B4 — Output sanitization
- [ ] Add one `sanitize_text()` used by `render.py`, `ui.py`, and `report.py`.
- [ ] Strip/replace C0 and C1 control characters except `\n`/`\t` (or render them visibly).
- [ ] Cover headers, URLs, cookie names/flags, and verdict text.
- [ ] Tests: `\x1b[2J` and OSC 8 in `Server`/`Location` absent from terminal and Markdown.
- [ ] Confirm normal UTF-8 and Rich markup still render.
- [ ] Update status file.

### B5 — Layer durations + timeout semantics (partial)
- [ ] Record each layer’s real `duration_ms` (DNS incl. NS walk, TLS incl. pass 2, HTTP incl. failed hop).
- [ ] TCP stops after the first successful address (keep all attempts in `data`).
- [ ] Bound the DNS NS walk by the remaining layer budget.
- [ ] Tests: wall-time vs reported duration; 4-address host with one dead address finishes near budget.
- [ ] Document remaining per-operation limits in README until Stage 16.
- [ ] Update status file.

### B6 — CLI validation + guarded writes
- [ ] `positive_timeout()` argparse type: finite, `0 < t <= 300`; clean `trace: error: …`.
- [ ] `try/except OSError` around `--report` and `--md` writes; no traceback.
- [ ] Top-level guard for unexpected exceptions printing a clean internal-error message.
- [ ] Keep exit codes: `0` success, `1` traced failure, `2` bad input.
- [ ] Tests (`tests/test_cli.py`): `--timeout -1/nan/0`, `--report <dir>`, `--md` unwritable.
- [ ] Update status file.

### Stage 14 close-out
- [ ] All six fixes `COMPLETED` with regression tests.
- [ ] Full suite passes; count and time recorded in the status file.
- [ ] Audit acceptance criteria §G4 items 1–6 verified.
- [ ] Wheel still contains all 10 signature YAMLs + `trace` entry point (if packaging touched).
- [ ] README limits reconciled where Stage 14 changed behaviour.

---

## Stage 15 — Accuracy and communication
- [ ] C1: `--cafile`, CA-bundle fallback, chain display (3.13+), honest TLS headline.
- [ ] C2: 3xx without usable `Location` / unsupported scheme is not “ALL GOOD”.
- [ ] C3: skipped-layer reason from layer data (IP target says “already an IP address”).
- [ ] C4: `sni_sent` is `None` for IP literals; render “none (IP target)”.
- [ ] C5: signature loader validates types/encoding and requires `regex` for `http.body`.
- [ ] C6: IPv6 report heading via `Target.url`; decide query handling.
- [ ] C7: redact userinfo from `--report` JSON (or document explicitly).
- [ ] C8: scoped IPv6 (`%25`) and IPv4-mapped IPv6.
- [ ] C9: platform-aware next-step commands.
- [ ] C10: gzip/deflate body snippets.
- [ ] C11: redirect-target `TIMEOUT`/`RESET`/`EMPTY_RESPONSE` wording.
- [ ] C12: reject hostnames with whitespace/control characters.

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
- [ ] Keep `docs/audits/stage-14-status.md` current after every fix.
- [ ] Keep this file’s checkboxes in sync with the status file.
