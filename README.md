# traceract

Trace a web request layer by layer (DNS, TCP, TLS, HTTP), say **where** it breaks and **why**, and list which
CDN / WAF / proxy / firewall signals show up on the path, each with an honest confidence level.

```
traceract www.python.org
```

It is an X-ray of the *network path*, not a browser: it cannot see browser cache, HSTS preload, extensions, or what
happens inside a CDN. It only reports what the path shows, and says how sure it is.

## Install

Python 3.11+ (developed and tested on 3.12, Windows and Linux).

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1          # Linux/macOS: source .venv/bin/activate
pip install -e .                      # gives you the `traceract` command
traceract example.com
```

Without installing: `pip install -r requirements.txt`, then `python -m traceract example.com`.

## Usage

```
traceract <url> [--timeout SECONDS] [--report FILE.json] [--md FILE.md]
```

| option | meaning |
|---|---|
| `url` | `https://example.com`, `example.com` (https assumed), `http://host:8080/path`, `https://[::1]:8443/` |
| `--timeout` | per-layer timeout in seconds (default 5). Slow paths need `--timeout 20`. |
| `--report FILE` | full raw result as JSON |
| `--md FILE` | readable markdown report (verdict, path, layers, evidence, hops, limits) |

Exit code: `0` all layers ok, `1` a layer failed, `2` bad input.

## What you get

For each layer, raw evidence and timings. Then three summaries.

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
| TLS | `UNTRUSTED_ISSUER` | untrusted CA **or** a missing intermediate (indistinguishable here) | medium |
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

- Cookie **values** are never stored, not in the JSON report and not in the markdown. Names and flags only.
- Redirect URLs are kept as-is and can carry tokens in query strings. Review reports before sharing them.

## Limits

- HTTP/1.1 only; the request identifies itself as `traceract/0.1` and has no browser fingerprint, so a WAF may
  treat it differently from a browser.
- Each redirect hop opens a new connection; hop timings include connect (and TLS) again.
- Only one IP is used for the TLS handshake and first HTTP hop (the first that connected).
- Firewalls are inferred from TCP behaviour, never observed.
- No hop-by-hop path (traceroute needs raw sockets), no browser-side effects.

## Ethics

Passive only: DNS lookups, one TCP connect per address, one TLS handshake (plus one verifying handshake), and plain
`GET` requests. It sends no attack payloads and does not try to trigger a WAF. Tools that do (for example
`wafw00f`) are for sites you own or are authorised to test; do not point anything active at third parties.

## Tests

```
python -m unittest discover -s tests -t .
```

Layer tests run against real local sockets, TLS servers and HTTP servers (certificates are generated in the test);
DNS tests use a fake resolver. Nothing in the suite needs the internet.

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
  render.py        terminal output (rich)
  cli.py           arguments
```

## Ideas, not promises

Fetch published CDN IP ranges, compare the system resolver with 8.8.8.8/DoH to spot DNS tampering, try
`/cdn-cgi/trace` on Cloudflare-fronted sites, detect SYN retransmission (packet loss) from connect-time patterns,
HTTP/2, a traceroute mode.
