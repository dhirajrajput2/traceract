"""Stage 4: HTTP. Redirect chain MANUALLY follow karo, har hop ka poora raw data save karo.

Kyun manual? Library (requests/httpx) redirects chupchap follow kar leti hai. Hume har hop pe dekhna hai:
status, Location, poore headers (CDN/WAF ke fingerprints yahin hain), Set-Cookie, body ka snippet (block page),
aur har hop ka time. Detection engine (Stage 5) isi raw data pe chalega.

Pehla hop: wahi IP use hota hai jis pe TCP layer ne connect kiya tha (consistency). Doosre host pe jaane wale
hops mein system resolver khud resolve karta hai (un hops ka DNS/TCP/TLS alag nahi toda jaata, v1 limit).

Limits (jaan-boojh ke):
  * http.client sirf HTTP/1.1 bolta hai. Browser h2/h3 bolta hai, toh kuch sites/WAF ka behaviour alag ho sakta hai.
  * Har hop naya connection hai (keep-alive reuse nahi), toh pehle hop ka connect_ms DNS/TCP/TLS layers ke time
    ko dobara naapta hai. Ye "request ka time" nahi, "naye connection + request" ka time hai.
  * Accept-Encoding: identity bhejte hain taaki body snippet padhne layak ho. Browser gzip/br maangta hai.
  * Body sirf pehle 2 KB tak padhte hain.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import time
from urllib.parse import urldefrag, urljoin, urlsplit

from ..models import LayerResult, Target
from . import tcp_layer, tls_layer

LAYER = "http"
USER_AGENT = "traceract/0.1 (diagnostic tool)"
REDIRECT_CODES = {301, 302, 303, 307, 308}
SNIPPET_BYTES = 2048

# Sirf hints hain, saboot nahi. Asli verdict Stage 7 mein headers/body se aayega.
_STATUS_HINTS = {
    400: "bad request",
    401: "authentication required",
    403: "forbidden: origin ACL, auth, or a WAF/CDN block (check headers and body)",
    404: "not found on the server that answered (could be CDN or origin)",
    429: "rate limited",
    500: "origin application error",
    502: "bad gateway: a proxy/CDN reached the origin but got an invalid reply",
    503: "service unavailable: origin overloaded/down, or maintenance",
    504: "gateway timeout: a proxy/CDN reached nothing from the origin in time",
}


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def parse_set_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name, _, value = parts[0].partition("=")
    # Cookie ki VALUE kabhi save nahi karte: session token ho sakta hai, aur --report share hoti hai.
    # Detection ko sirf naam aur flags chahiye.
    safe_raw = "; ".join([f"{name}=<{len(value)} chars hidden>"] + parts[1:])
    flags, samesite = [], None
    for p in parts[1:]:
        key, _, val = p.partition("=")
        key = key.strip().lower()
        if key == "samesite":
            samesite = val.strip()
        elif key in ("secure", "httponly"):
            flags.append(key)
    return {"name": name, "flags": flags, "samesite": samesite, "raw": safe_raw}


def _snippet(body: bytes, content_type: str | None) -> str | None:
    ct = (content_type or "").lower()
    if not body or not any(t in ct for t in ("text", "json", "xml", "javascript")):
        return None
    return body.decode("utf-8", errors="replace")


def _fetch(url: str, pinned_ip: str | None, timeout: float, ctx: ssl.SSLContext | None) -> dict:
    u = urlsplit(url)
    https = u.scheme == "https"
    host = u.hostname
    port = u.port or (443 if https else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")

    t0 = time.perf_counter()
    raw = socket.create_connection((pinned_ip or host, port), timeout=timeout)
    try:
        sock = ctx.wrap_socket(raw, server_hostname=host) if https else raw
    except BaseException:
        raw.close()
        raise
    connect_ms = _ms(t0)
    peer = sock.getpeername()[0]

    conn = (http.client.HTTPSConnection(host, port, timeout=timeout) if https
            else http.client.HTTPConnection(host, port, timeout=timeout))
    conn.sock = sock  # apna socket do: connect ki jagah (pinned IP + verified TLS)
    try:
        t1 = time.perf_counter()
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*",
                                           "Accept-Encoding": "identity", "Connection": "close"})
        resp = conn.getresponse()
        ttfb_ms = _ms(t1)
        headers = [[k, v] for k, v in resp.getheaders()]   # list: duplicate headers (Set-Cookie) bachte hain
        try:
            body = resp.read(SNIPPET_BYTES)
        except Exception:
            body = b""
        ctype = resp.getheader("Content-Type")
        return {
            "url": url, "ip": peer, "status": resp.status, "reason": resp.reason,
            "http_version": "HTTP/1.0" if resp.version == 10 else "HTTP/1.1",
            "connect_ms": connect_ms, "ttfb_ms": ttfb_ms, "total_ms": _ms(t0),
            "headers": headers,
            "cookies": [parse_set_cookie(v) for k, v in headers if k.lower() == "set-cookie"],
            "body_snippet": _snippet(body, ctype),
            "location": resp.getheader("Location"),
        }
    finally:
        conn.close()


def classify_hop_error(exc: BaseException, host: str | None) -> tuple[str, str]:
    if isinstance(exc, http.client.RemoteDisconnected):
        return "EMPTY_RESPONSE", "server closed the connection without any reply (crash, or WAF/proxy dropped it)"
    if isinstance(exc, socket.gaierror):
        return "DNS_FAIL", f"could not resolve {host} (redirect target)"
    if isinstance(exc, ssl.SSLError):
        return tls_layer.classify_exc(exc)
    if isinstance(exc, http.client.HTTPException):
        return "BAD_RESPONSE", f"malformed HTTP response ({type(exc).__name__}: {exc})"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "TIMEOUT", "no response before timeout: slow origin or hung proxy"
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "RESET", "connection reset while talking HTTP: server, WAF or proxy killed it"
    return tcp_layer.classify(exc)


def run(target: Target, timeout: float = 5.0, prior: list[LayerResult] | None = None,
        cafile: str | None = None, max_redirects: int = 10) -> LayerResult:
    tcp = next((r for r in (prior or []) if r.layer == "tcp"), None)
    first_ip = tcp.data.get("connected_ip") if tcp else None
    origin = (target.scheme, target.host.lower(), target.port)
    ctx = None

    url = target.url
    hops: list[dict] = []
    warnings: list[str] = []
    seen = {urldefrag(url)[0]}
    started = time.perf_counter()

    def finish(ok: bool, kind: str | None, message: str | None) -> LayerResult:
        final = hops[-1] if hops and "status" in hops[-1] else None
        data = {"hops": hops, "redirect_count": max(0, len([h for h in hops if h.get("status") in REDIRECT_CODES])),
                "final_url": final["url"] if final else None,
                "final_status": final["status"] if final else None, "warnings": warnings}
        total = round(sum(h.get("total_ms", 0.0) for h in hops), 2)
        return LayerResult(layer=LAYER, ok=ok, duration_ms=total or _ms(started), data=data,
                           error=f"{kind}: {message}" if kind else None, error_kind=kind)

    for _ in range(max_redirects + 1):
        u = urlsplit(url)
        host = u.hostname
        https = u.scheme == "https"
        port = u.port or (443 if https else 80)
        if https and ctx is None:
            ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        pinned = first_ip if (u.scheme, (host or "").lower(), port) == origin else None
        try:
            hop = _fetch(url, pinned, timeout, ctx)
        except Exception as exc:
            kind, message = classify_hop_error(exc, host)
            hops.append({"url": url, "error": kind, "message": message})
            return finish(False, kind, f"{message} (hop {len(hops)}: {url})")
        hops.append(hop)

        loc = hop["location"]
        if hop["status"] in REDIRECT_CODES and loc:
            nxt = urldefrag(urljoin(url, loc))[0]
            if urlsplit(nxt).scheme not in ("http", "https"):
                warnings.append(f"redirect to unsupported scheme, stopped: {nxt}")
                break
            if u.scheme == "https" and urlsplit(nxt).scheme == "http":
                warnings.append(f"HTTPS -> HTTP downgrade redirect: {url} -> {nxt}")
            if nxt in seen:
                return finish(False, "REDIRECT_LOOP", f"redirects back to an earlier URL: {nxt}")
            seen.add(nxt)
            url = nxt
            continue
        break
    else:
        return finish(False, "TOO_MANY_REDIRECTS", f"more than {max_redirects} redirects")

    final = hops[-1]
    if final["status"] >= 400:
        hint = _STATUS_HINTS.get(final["status"], "error status")
        return finish(False, f"HTTP_{final['status']}", f"{final['status']} {final['reason']}: {hint}")
    return finish(True, None, None)
