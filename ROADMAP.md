# Traceract — Roadmap

> Detailed findings, reproductions, and acceptance criteria live in
> [`docs/audits/technical-audit.md`](docs/audits/technical-audit.md).
> Live Stage 15 implementation state lives in
> [`docs/audits/stage-15-status.md`](docs/audits/stage-15-status.md); Stage 14's completion record is
> [`docs/audits/stage-14-status.md`](docs/audits/stage-14-status.md).
> Actionable tasks live in [`TODO.md`](TODO.md).
>
> **Status of Stage 14:** COMPLETED (6 of 6 fixes). Committed as `6e4763d`; full suite 277 tests, OK.
> **Status of Stage 15:** IMPLEMENTED, NOT COMMITTED (remediated after independent review 2026-12-17; full suite
> 338 tests, OK; awaiting approval). See the status file before touching code.

The stages below are the agreed plan from the audit. Stage 15 is the current stage; later stages are planned,
not started.

---

## Stage 14 — Correctness hardening (P0/P1, ~1–2 days) — COMPLETED

**Goal:** remove crashes, false diagnoses, privacy leaks, and misleading timings/timeout behaviour without
changing the architecture or the signature format.

**Outcome (2026-12-16):** all six fixes landed with regression tests, plus the independent-review remediation
F1/F2/F4/F7. Commit `6e4763d`; full suite `Ran 277 tests`, `OK`. Details, exact commands and known limitations
are in [`docs/audits/stage-14-status.md`](docs/audits/stage-14-status.md). POSIX and a wheel rebuild were not
run in that session and are not claimed.

Ordered by smallest-risk / biggest-visible-win first:

1. **B2 — Trailing-dot normalization.** `trace "https://www.python.org."` must match curl.
2. **B1 — Safe redirect parsing + `BAD_REDIRECT`.** A remote `Location` must never crash the CLI.
3. **B3 — Cookie parser/redaction.** No cookie value bytes in `raw`, headers, JSON, or Markdown.
4. **B4 — Output sanitization.** No raw C0/C1 control characters in terminal or reports.
5. **B5 — Duration accounting + TCP stop-after-first-success (partial).** Per-layer `duration_ms` reflects
   real wall time; `--timeout` stops multiplying with address/label count.
6. **B6 — CLI validation + guarded report writes.** Invalid timeouts and unwritable paths exit cleanly.

**Done when:** all six are `COMPLETED` in `docs/audits/stage-14-status.md`, their regression tests exist and
pass, the full suite passes, and the audit acceptance criteria (§G4 items 1–6) hold. **All met.**

---

## Stage 15 — Accuracy and communication (P1/P2) — IMPLEMENTED, NOT COMMITTED (remediated 2026-12-17, awaiting approval)

Live state, implementation order and the per-fix record are in
[`docs/audits/stage-15-status.md`](docs/audits/stage-15-status.md). All 11 findings (C1, C3–C12) are `COMPLETED`
with regression tests; full suite `Ran 338 tests, OK` (2026-12-17, after the independent-review remediation of
C4 IP-literal verification and C1 invalid CA bundle). C2 was resolved in Stage 14. Commit/push needs explicit
approval.

1. **C1 — TLS trust communication.** Expose `--cafile` (validated at option-parse time; invalid/empty/unreadable
   PEM is a clean exit-2 input error naming the file); optional bundled Mozilla CA fallback on verify codes
   20/21; show the served chain on Python 3.13+ (`get_unverified_chain`); headline “TLS verification failed
   for this client” + “compare with a browser”. *(C1 is environment-dependent; do not describe it as a
   deterministic bug without a fresh reproduction.)*
2. **C2 — 3xx handling. RESOLVED in Stage 14 (part of B1).** `BAD_REDIRECT` for unfollowable redirects,
   `UNFOLLOWED_REDIRECT` for 300/304/305/306. Kept in the audit as history, not as Stage 15 work.
3. **C3 — Skipped-layer reason.** Use the layer’s own `reason` (“already an IP address”) instead of the
   generic “plain http, no TLS”.
4. **C4 — `sni_sent` for IP literals.** Report `none (IP target)` for IPs; the IP literal itself is passed as
   `server_hostname` so certificate IP-SAN verification still runs (OpenSSL sends no SNI for IPs). Never pass
   `server_hostname=None` with `check_hostname=True`.
5. **C6 — IPv6 report heading.** Use `Target.url`/`Target.authority`; decide and document query handling.
6. **C5 — Signature loader validation.** Non-UTF-8 YAML, list-typed `role`/`confidence`, non-string `name`,
   `http.body` without `regex` → clean `SignatureError` naming the file.
7. **C7 — Userinfo redaction.** Do not persist `user:secret@` in `--report` JSON; or document it explicitly.
8. **C9 — Platform-aware next steps.** Generate Linux/macOS equivalents of `Resolve-DnsName`/`tracert`.
9. **C10 — Gzip/deflate bodies.** Decompress with stdlib or skip the snippet with a note (unknown and stacked
   encodings are skipped with a note).
10. **C11 — Redirect-target failure wording.** `TIMEOUT`/`RESET`/`EMPTY_RESPONSE` after a redirect must say
    “the redirect target …”.
11. **C12 — Host validation.** Reject whitespace/control characters in hostnames.
12. **C8 — IPv6 edge cases.** Decode `%25` zones; handle IPv4-mapped addresses (or use `getaddrinfo`).

---

## Stage 16 — Performance (P2, ~2–3 days)

1. **DNS:** A and AAAA in parallel; NS walk bounded by the remaining layer budget; stop NS walk on
   NXDOMAIN/timeout.
2. **TCP:** stop after the first success **or** race addresses (Happy Eyeballs); keep all attempts in `data`
   for the “works on some IPs only” warning.
3. **TLS:** reuse a single handshake for the first HTTP hop (larger refactor; keep the double handshake for
   the certificate verdict).
4. **De-duplication (D1):** one `utils.ms_since`, one `INTERESTING_HEADERS` constant, one role registry
   (derived `ROLE_WORDS`/`TIERS`), one `describe_layer()` used by UI and Markdown.

---

## Stage 17 — Signatures and docs (data-only, ongoing)

- **New signatures:** Azure Front Door/App Gateway, Google Cloud CDN/GFE, Envoy, HAProxy, Traefik, IIS,
  Apache, Caddy, Vercel, Netlify, GitHub Pages, Cloudflare `cf-mitigated` (challenge vs block), Fastly
  `x-cache`/`x-served-by` variants, Akamai `Server-Timing`.
- **Docs corrections (D2):** README “per-layer timeout”, “one TLS handshake” (HTTP adds a third), cookie
  invariant caveat until B3 lands, AGENTS “one consistent total time”.
- **D3:** `report._layer_detail` must respect `skipped`.

---

## Stage 18 — Release hygiene (P3)

- Add `LICENSE`, `authors`, `urls`, `classifiers`, `keywords`, `license` to `pyproject.toml`.
- Add `--version`; single source of truth for the version (currently `0.1.0` in `pyproject.toml` and
  `traceract/0.1` in `USER_AGENT`).
- Add a `traceract` console-script alias beside `trace` for backward compatibility.
- Add CI running the existing suite plus the new tests on Linux, Windows, and macOS.
- Optional `py.typed` if typing is officially claimed.
- Review `.gitignore` (`*.json` may hide fixtures).

---

## Cross-cutting rules for every stage

- Preserve layered architecture: layers collect raw facts; interpretation stays in `verdict.py`/`path.py`/
  output modules.
- Vendors are data (YAML), never code.
- Never inflate confidence; `seen: docs` caps at medium.
- Cookie values must never be stored, rendered, or serialized (all cookie fixes must preserve this).
- Every new `error_kind` needs a verdict, a next step, and an entry in `Coverage.KINDS`
  (`tests/test_verdict.py`).
- Add dependencies to **both** `pyproject.toml` and `requirements.txt`.
- Tests must not require internet.
- Update the live stage status file (`docs/audits/stage-15-status.md` for Stage 15) and `TODO.md` as work
  lands; never rely on chat history.
