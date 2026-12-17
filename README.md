# traceract

Trace a web request layer by layer (DNS, TCP, TLS, HTTP), say **where** it breaks and **why**, and list which
CDN / WAF / proxy / firewall signals show up on the path, each with an honest confidence level.

```
traceract www.python.org
```

It is an X-ray of the *network path*, not a browser: it cannot see browser cache, HSTS preload, extensions, or what
happens inside a CDN. It only reports what the path shows, and says how sure it is.

## Quick start

Requires **Python 3.11 or newer**. Free and open source under the MIT license.

Install [pipx](https://pipx.pypa.io/) first:

- **Windows (PowerShell):** `py -m pip install --user pipx` then `py -m pipx ensurepath`
- **macOS (Homebrew):** `brew install pipx` then `pipx ensurepath`
- **Linux:** `python3 -m pip install --user pipx` then `python3 -m pipx ensurepath`

Then install traceract from GitHub and run it:

```bash
pipx install https://github.com/dhirajrajput2/traceract/archive/refs/heads/main.zip
traceract example.com
traceract --web
```

Upgrade with `pipx upgrade traceract` and uninstall with `pipx uninstall traceract`.

## Install

From a checkout (gives you both `traceract` and `trace` commands):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1          # Linux/macOS: source .venv/bin/activate
pip install .                         # or editable: pip install -e .
traceract --version
traceract example.com
```

With pipx (installs the same `traceract` command in its own environment):

```powershell
pipx install .
```

For local development without installing: `pip install -r requirements.txt`, then `python -m traceract example.com`.
The local browser UI is available with `traceract --web` (or `python -m traceract --web`).

## Usage

```
trace <url> [-d] [--timeout SECONDS] [--cafile FILE.pem] [--upstream HOST:PORT] [--service NAME] [--proxy-config PATH] [--fix] [--no-anim] [--report FILE.json] [--md FILE.md]
python -m traceract --web [--port 8765]
```

| option | meaning |
|---|---|
| `url` | `https://example.com`, `example.com` (https assumed), `http://host:8080/path`, `https://[::1]:8443/`; a trailing DNS root dot is normalized (`www.python.org.` is `www.python.org`) |
| `--version` | print the traceract version (`traceract 0.1.0`) and exit |
| `--timeout` | shared wall-clock budget per layer in seconds, `0 < t <= 300` (default 5). Everything a layer does shares it: DNS A/AAAA plus the NS walk, all TCP attempts, both TLS handshakes, every redirect hop. A full run is **not** strictly bounded to 4×: the budget is cooperative (not a watchdog), and name resolution (`getaddrinfo`) has no portable timeout in the stdlib. Slow paths need `--timeout 20`. |
| `--cafile FILE` | PEM CA bundle used for TLS verification, for a private or enterprise CA. The file is validated when the options are parsed: a missing, empty, unreadable or non-PEM file is an input error (exit code `2`) naming the file, and never silently falls back to the system trust store. There is no flag to disable verification. |
| `--upstream HOST:PORT` | run this on the server: when the trace ends in HTTP 502, traceract makes one read-only TCP connect to this upstream and reports whether it is reachable (refused, timed out, ok) in the verdict. |
| `--service NAME` | use this service name in printed fix/check commands instead of `<service-name>` |
| `--proxy-config PATH` | use this proxy config path in printed check/validate/reload commands instead of placeholders |
| `--fix` | opt-in local fix execution: offers supported actions (start/restart a service, reload Nginx) with the exact command and a `y/N` prompt (default No). Non-interactive sessions run nothing. On macOS it is print-only: commands are shown but never run. |
| `--web` | serve a minimal local browser UI on `127.0.0.1` (default port 8765; `--port` overrides). Read-only: no fix actions, and requests with a non-local Host header are rejected. |
| `-d`, `--details` | show every field of every layer, not just the short summary |
| `--no-anim` | no live animation (it is switched off by itself when output is a pipe or a file) |
| `--report FILE` | full raw result as JSON |
| `--md FILE` | readable markdown report (verdict, path, layers, evidence, hops, limits) |

Exit code: `0` all layers ok, `1` a layer failed (or a `--report`/`--md` file could not be written),
`2` bad input (bad URL or bad option). An unexpected internal error prints a one-line message instead of a
traceback and exits `1`; set `TRACERACT_DEBUG=1` to see the traceback.

## What you get

By default you get a short, plain-English picture. On a terminal the top part is **live**: a packet moves along
`YOU -> DNS -> TCP -> TLS -> HTTP -> SITE`, the running layer shows a spinner and a timer, and every finished layer turns
into one line saying what happened. When output goes to a pipe or a file (or with `--no-anim`) you get only the final picture.

A healthy request (captured against a local test server, so the Cloudflare-style headers are simulated):

```
Tracing http://127.0.0.1:8080/   3.0 ms

YOU ──────── DNS ──────── TCP ──────── TLS ──────── HTTP ──────── SITE

DNS   SKIP       0.0 ms  already an IP address, no lookup needed
TCP   OK         1.0 ms  connected to 127.0.0.1:8080
TLS   SKIP       0.0 ms  plain http: nothing is encrypted
HTTP  OK         1.8 ms  301 -> 200 OK  at http://127.0.0.1:8080/home

IN FRONT OF THE SITE  (what else answers on the way)
  cloudflare  CDN  sure  header cf-ray (hop 2) = 8a1f2c3d4e5f6a7b-BOM
  path: You -> DNS -> Edge: cloudflare [cdn] -> Origin (not directly visible)

╭─ RESULT ─────────────────────────────────────────────────────────────────────────────────────╮
│ ALL GOOD  final answer: 200 OK   (total 3.0 ms)                                              │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯
more:  --details (every field)   --md report-x.md (save)   --no-anim
```

When something breaks, the red segment shows where, and the box says why, how sure the tool is, and what to check next:

```
Tracing http://127.0.0.1:50000/   0.5 ms

YOU ──────── DNS ────X··· TCP ········ TLS ········ HTTP ········ SITE

DNS   SKIP       0.0 ms  already an IP address, no lookup needed
TCP   FAIL       0.4 ms  REFUSED: RST received: host is reachable but nothing listens on this p…
TLS   not run
HTTP  not run

╭─ RESULT ─────────────────────────────────────────────────────────────────────────────────────╮
│ BROKE AT TCP                                                                                 │
│ Port 50000 refused the connection (RST)                                                      │
│ How sure about the cause: sure                                                               │
│ Why: Every IP answered with a reset: the host is reachable but nothing listens on port       │
│ 50000, or a firewall is actively rejecting.                                                  │
│ Check next:                                                                                  │
│   1. Is the service running and bound to this port (not only to 127.0.0.1)?                  │
│   2. Right port? https defaults to 443 and http to 80                                        │
│   3. Look for firewall REJECT rules                                                          │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯
more:  --details (every field)   --md report-x.md (save)   --no-anim
```

"How sure" is about the **cause**, not the symptom. A refused connection is certain; a timeout is only a guess,
because a firewall drop, a dead host and packet loss look the same from outside.

For HTTP 502, TCP refused, TCP timeout, TLS expired, hostname mismatch and untrusted chain, the verdict also
lists **evidence**, **likely causes** and **next steps** (a read-only command per OS plus what to expect). The
same fields appear in the CLI output, the JSON report and the Markdown report; traceract prints commands and
never runs them. With `--upstream HOST:PORT`, a 502 verdict also says whether that upstream accepted a TCP
connection.

For the same cases, verdicts now also include **fix steps** (command, what it changes, expected result and how to
undo it). Steps that change the system are marked; config is validated before reload (for example `nginx -t`).
When the cause is unknown, only read-only diagnostic steps are shown. Traceract prints commands and never runs
them, and never suggests disabling TLS verification. Output order is diagnosis, checks, fix, verify; the same
fields appear in CLI, JSON and Markdown.

With `--fix`, traceract can run only built-in actions (service start/restart, Nginx reload on Linux
`systemctl` or Windows PowerShell) after showing the exact command and asking `y/N` (default No).
Steps with placeholders and all other steps stay print-only. `nginx -t` runs before reload and stops
on failure; execution stops on the first failed action. Afterwards the diagnosis is rerun and
before/after is printed as fixed or not fixed; executed actions and exit codes go into JSON and Markdown.

### Local browser UI

Run `python -m traceract --web` and open `http://127.0.0.1:8765/`. The single page takes a URL plus optional
upstream, service and proxy config, calls the same diagnosis engine, and shows the JSON report data as a layer
timeline, verdict, evidence, likely causes, next steps, fix steps and verify command, with copy buttons on
commands. All target-derived text is rendered as text, never HTML. It is local-only (127.0.0.1 and Host header
checked) and read-only: no `--fix` or actions run from the browser.

### `--details`

Adds, after the summary, every field of every layer (resolver, all IPs, certificate fields, every redirect hop with
timings and headers, cookie names and flags), the full evidence table with a "rule not yet seen live" tag where it applies,
and the long verdict:

```
PATH      You -> DNS -> Edge: fastly [cdn] -> Proxy: nginx? -> Proxy: varnish? -> Origin (not directly visible)
          no marker = high confidence, ? = medium, ?? = low (a guess). Order inside one tier is not known.

EVIDENCE
 high   fastly      cdn           dns   CNAME target = dualstack.python.map.fastly.net
 medium fastly      cdn           http  header x-served-by (hop 1) = cache-iad-kcgs7200144-IAD, ...
 medium nginx       reverse-proxy http  header server (hop 1) = nginx
 medium varnish     reverse-proxy http  header via (hop 1) = 1.1 varnish, 1.1 varnish, 1.1 varnish

VERDICT   DNS ok   TCP ok   TLS ok   HTTP ok
  All layers OK: final response 200 OK
```

When something breaks, the verdict says which layer, the likely cause, how sure it is, and what to check next:

```
VERDICT   DNS skipped   TCP FAIL   TLS not run   HTTP not run
  No reply from port 81 (timeout)   confidence: low
  SYN packets got no answer within the timeout. Most often a firewall, security group or ACL silently dropping
  them; equally possible: host down, wrong IP, or a routing blackhole. A timeout cannot tell these apart, so the
  firewall explanation is a guess.
  next 1: Try from another network (phone hotspot) to see if it is specific to your path
```

## What each failure means

| layer | code | meaning | confidence of the cause |
|---|---|---|---|
| DNS | `NXDOMAIN` | the name does not exist | high |
| DNS | `SERVFAIL` | broken authoritative NS or DNSSEC failure | medium |
| TCP | `REFUSED` | reachable, nothing listening (or an active REJECT: they look identical) | high |
| TCP | `TIMEOUT` | no reply: a firewall DROP is *one* possibility, host down or loss are others | low |
| TLS | `CERT_EXPIRED`, `HOSTNAME_MISMATCH`, `SELF_SIGNED` | the certificate itself is the problem | high |
| TLS | `UNTRUSTED_ISSUER` | untrusted CA **or** a missing intermediate (indistinguishable here). The headline says the verdict is for *this client*: if the chain verifies against the public Mozilla bundle, the message names the local trust store as the likely cause and suggests `--cafile` or comparing with a browser. | medium |
| HTTP | 403 with a recognised block page | blocked by that vendor's security layer | medium (high only if that block-page rule was seen live) |
| HTTP | 403 with only a CDN present | edge or origin? headers cannot tell | low |
| HTTP | 502 behind an identified CDN | the origin gave the edge a bad reply | medium |
| HTTP | 502 with no proxy identified | unconfirmed: some servers emit 502 themselves | low |

Every error code a layer can produce has its own verdict (a test enforces that); unknown codes fall back to a
generic verdict at low confidence instead of crashing.

## How detection stays honest

1. **Signatures are data, not code.** They live in `traceract/detect/signatures/*.yaml`.
2. **Confidence is never inflated.** A component's confidence is that of its strongest single signal. A 403 plus
   "Cloudflare is present" is low; a 403 plus Cloudflare's block page is medium until that block-page rule has been seen live, then high.
3. **No match is not "nothing there".** Proxies can strip headers; the output says so.
4. **Each rule says whether this tool has actually seen it** (`seen: live`) or only wrote it from documentation
   (`seen: docs`). Treat `docs` rules as unverified.

Current signature status:

| component | role | rules seen live | status |
|---|---|---|---|
| akamai | cdn | 2/8 | partly seen live |
| aws-alb | load-balancer | 0/2 | docs only, never seen by this tool |
| cloudflare | cdn | 5/6 | partly seen live |
| cloudfront | cdn | 5/6 | partly seen live |
| fastly | cdn | 3/4 | partly seen live |
| firewall | firewall | 0/2 | rule fires on real TCP timeouts, but whether a firewall is really there can never be confirmed |
| imperva | waf | 0/5 | docs only, never seen by this tool |
| nginx | reverse-proxy | 1/1 | seen live |
| sucuri | waf | 0/3 | docs only, never seen by this tool |
| varnish | reverse-proxy | 1/2 | partly seen live |

Notable real-world findings that shaped the rules: `www.microsoft.com` (Akamai) did not send `server: AkamaiGHost`,
`aws.amazon.com` (CloudFront) sent the generic `server: Server`, and cloudflare.com's own site sent
`x-served-by: marketing-site`, so that header alone is **not** treated as Fastly.

### Adding a signature

Add a file, change no code:

```yaml
component: acme-cdn
role: cdn                       # cdn | waf | reverse-proxy | load-balancer | firewall | origin | dns-provider
rules:
  - source: http.header         # dns.nameserver | dns.cname | tcp.failure | tls.issuer | tls.san
    name: x-acme-request-id     #   | http.header | http.cookie | http.body
    confidence: high            # high | medium | low
    seen: docs                  # live = observed on a real response, docs = unverified
    note: "Why this signal, and where it can be wrong."
```

A malformed file is reported by name and detection is skipped; it never crashes the trace.

## Privacy

- Cookie **values** are never stored, not in the JSON report and not in the markdown. Names and flags only —
  this also holds for malformed `Set-Cookie` headers where the value contains `;` or quotes, and for the obsolete
  `Set-Cookie2` header.
- URL userinfo (`https://user:secret@host/`) is dropped from the saved target: this tool never uses credentials,
  and the traced host and path stay the same.
- Redirect URLs are kept as-is and can carry tokens in query strings. Review reports before sharing them.
- The markdown heading omits the query string. Hop URLs and the JSON report keep it.

## Limits

- HTTP/1.1 only; the request identifies itself as `traceract/0.1` and has no browser fingerprint, so a WAF may
  treat it differently from a browser.
- Each redirect hop opens a new connection; hop timings include connect (and TLS) again.
- A layer's displayed time is the time spent inside the layer after its setup. The first TLS context load
  (CA-store) and DNS resolver construction happen before the timer starts, so they are not included. `--timeout`
  is a cooperative per-layer budget shared by everything that layer does (A/AAAA plus the NS walk, every address
  attempt, both TLS handshakes, every redirect hop). A whole run is not a hard 4 × timeout bound: a blocking
  `getaddrinfo` (used for redirect hostnames) cannot be interrupted portably. TCP stops at the first address that
  connects, so a host with one reachable address does not cost the timeout four times.
- Only one IP is used for the TLS handshake and first HTTP hop (the first that connected).
- On Python 3.12 the TLS layer can show only the leaf certificate; the full served chain is shown on 3.13+, and
  the output says "not available" instead of implying the chain is complete. The tool never disables certificate
  verification. If the local trust store cannot build a chain that the public bundle can, the verdict says so.
- IP-literal targets (`https://127.0.0.1/`, `https://[::1]:8443/`) are verified against the certificate's IP SAN,
  exactly like hostnames are verified against DNS SANs. No SNI is sent for an IP literal (RFC 6066), and the
  output says `sni none (IP target)`.
- Response bodies are decompressed for `gzip`/`deflate` only (2 KB cap). Any other `Content-Encoding` (for example
  `br`) and stacked encodings (for example `gzip, br`) are reported as a skipped snippet instead of mojibake.
- Next-step commands are generated for the OS the tool runs on (Windows: `Resolve-DnsName`, `tracert`, `curl.exe`;
  Linux/macOS: `dig`, `traceroute`, `curl`).
- Firewalls are inferred from TCP behaviour, never observed.
- A redirect this tool cannot follow is a **failure**, not a pass: a `3xx` whose `Location` is missing, empty,
  malformed (for example an out-of-range port or broken IPv6), or not `http`/`https` is reported as
  `BAD_REDIRECT` with exit code `1`, together with the offending URL. The tool does not guess where the server
  meant to send you.
- No hop-by-hop path (traceroute needs raw sockets), no browser-side effects.

## Ethics

Passive only: DNS lookups, one TCP connect per address until one succeeds, two TLS handshakes for the
certificate verdict (a third only when a public-bundle cross-check is available and the local store cannot build
the chain), plus one per HTTP hop (redirects included), and plain `GET` requests. It sends no attack
payloads and does not try to trigger a WAF. Tools that do (for example
`wafw00f`) are for sites you own or are authorised to test; do not point anything active at third parties.

## Tests

```
python -m unittest discover -s tests -t .
```

Layer tests run against real local sockets, TLS servers and HTTP servers (certificates are generated in the test);
DNS tests use a fake resolver, and the animation is tested with a fake clock. Nothing in the suite needs the internet.

## Layout

```
traceract/
  target.py        URL -> scheme/host/port/path (punycode, IPv6, clean errors)
  layers/          dns_layer, tcp_layer, tls_layer, http_layer: collect raw data, no printing
  pipeline.py      runs layers in order, stops at the first failure
  detect/          engine.py + signatures/*.yaml
  verdict.py       "where, why, how sure, what next"
  path.py          the PATH line
  report.py        markdown report
  sanitize.py      control characters -> visible text (terminal/report boundary)
  render.py        the detailed terminal blocks (rich), used by --details
  ui.py            the default view: live packet animation + plain-English summary
  cli.py           arguments
```

## Ideas, not promises

Fetch published CDN IP ranges, compare the system resolver with 8.8.8.8/DoH to spot DNS tampering, try
`/cdn-cgi/trace` on Cloudflare-fronted sites, detect SYN retransmission (packet loss) from connect-time patterns,
HTTP/2, a traceroute mode.
