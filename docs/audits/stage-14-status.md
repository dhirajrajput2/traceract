# Stage 14 — Implementation Status

> **Live document.** Update this file after **every** completed fix, and whenever a fix changes state.
> Do not rely on conversation history: a fresh session must be able to resume from here.
>
> **Source of truth for findings:** [`technical-audit.md`](technical-audit.md)
> **Staged plan:** [`../../ROADMAP.md`](../../ROADMAP.md)
> **Actionable task list:** [`../../TODO.md`](../../TODO.md)

---

## 0. Snapshot

| Field | Value |
|---|---|
| Stage | **14 — correctness hardening** |
| Baseline commit | `7600a8a` (`main`) |
| Worktree state at audit end | clean (audit only created docs) |
| Implementation started | **No** |
| Fixes complete | **0 / 6** |
| Fixes in progress | **0** |
| Fixes blocked | **0** |
| Regression tests added | **0** |
| Last full suite run | 209 tests, 16.730 s, **OK** (audit baseline, before any fix) |
| Last updated | 2026-12-15 (audit persisted) |

**Rule:** a fix is only `COMPLETED` when (a) code is changed, (b) at least one regression test covers it,
(c) the full suite passes, and (d) this table and the fix section are updated with the command and result.

---

## 1. Status of the six Stage 14 fixes

| # | Fix | Severity | Status | Regression test | Notes |
|---|---|---|---|---|---|
| B1 | Safe redirect parsing + `BAD_REDIRECT` kind | Critical | **NOT STARTED** | none | `http_layer.py:148-177`, `verdict.py:463-470` |
| B2 | Normalize trailing-dot hostnames | High | **NOT STARTED** | none | `target.py:40-64` |
| B3 | Cookie parser / full value redaction | High (privacy) | **NOT STARTED** | none | `http_layer.py:37-51`, `:88-91` |
| B4 | Sanitize control chars at output boundaries | High (security) | **NOT STARTED** | none | `render.py:128`, `ui.py:287`, `report.py:90-96` |
| B5 | Real layer durations / timeout semantics (partial) | High | **NOT STARTED** | none | `dns_layer.py`, `tcp_layer.py`, `tls_layer.py`, `http_layer.py` |
| B6 | CLI timeout validation + guarded report writes | Medium/High | **NOT STARTED** | none | `cli.py:22-32`, `:35-99` |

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
Status: NOT STARTED
Started: —
Files changed: —
Regression tests: —
Commands run: —
Result: —
Remaining issues: none recorded
Acceptance criteria: see technical-audit.md §B1
```

### B2 — Trailing-dot hostnames

```text
Status: NOT STARTED
Started: —
Files changed: —
Regression tests: —
Commands run: —
Result: —
Remaining issues: none recorded
Acceptance criteria: see technical-audit.md §B2
```

### B3 — Cookie parser / redaction

```text
Status: NOT STARTED
Started: —
Files changed: —
Regression tests: —
Commands run: —
Result: —
Remaining issues: none recorded
Acceptance criteria: see technical-audit.md §B3
```

### B4 — Output sanitization

```text
Status: NOT STARTED
Started: —
Files changed: —
Regression tests: —
Commands run: —
Result: —
Remaining issues: none recorded
Acceptance criteria: see technical-audit.md §B4
```

### B5 — Layer durations / timeout semantics (partial)

```text
Status: NOT STARTED
Started: —
Files changed: —
Regression tests: —
Commands run: —
Result: —
Remaining issues: full parallel DNS/TCP is Stage 16, not Stage 14
Acceptance criteria: see technical-audit.md §B5
```

### B6 — CLI validation + guarded writes

```text
Status: NOT STARTED
Started: —
Files changed: —
Regression tests: —
Commands run: —
Result: —
Remaining issues: none recorded
Acceptance criteria: see technical-audit.md §B6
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
| `tests/test_dns.py`, `tests/test_tcp.py` | duration = wall time; TCP stops after first success | B5 |

**Not yet written or run.** Do not check these off until they exist and pass.

---

## 4. Modified files tracking

Update when a fix touches code. The audit baseline is commit `7600a8a`.

| Date | Fix | Files | Tests added | Suite result |
|---|---|---|---|---|
| 2026-12-15 | audit only | `docs/audits/*`, `ROADMAP.md`, `TODO.md`, `AGENTS.md` | none | 209 tests / OK (baseline, pre-change) |

---

## 5. Remaining issues and carry-over to Stage 15+

Stage 14 deliberately does **not** include these; they are tracked in `ROADMAP.md` and `technical-audit.md`.

- **C1** TLS trust-store disagreement, no `--cafile`, no chain visibility (environment-dependent; see audit §C1).
- **C2** 3xx without `Location` still reported as “ALL GOOD” (overlaps B1 — decide whether to fold the
  “unfollowed redirect” case into the B1 `BAD_REDIRECT` verdict or keep a separate kind).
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
6. Do not start Stage 15 work until all six Stage 14 fixes are `COMPLETED` (or explicitly deferred here).
