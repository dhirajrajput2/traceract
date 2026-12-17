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
import zlib
from urllib.parse import urldefrag, urljoin, urlsplit

from ..models import LayerResult, Target
from . import tcp_layer, tls_layer

LAYER = "http"
USER_AGENT = "traceract/0.1 (diagnostic tool)"
REDIRECT_CODES = {301, 302, 303, 307, 308}
SNIPPET_BYTES = 2048

def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def _budget(deadline: float) -> float:
    """Layer deadline se bacha hua time (seconds). Khatam ho gaya to timeout raise karo.

    Har blocking step (connect, TLS wrap, request/read) se pehle ye dobara call hota hai: ek hi
    step ko poora `--timeout` dena deadline ko 2x tod deta hai.
    """
    left = deadline - time.perf_counter()
    if left <= 0:
        raise socket.timeout("the per-layer time budget ran out")
    return left


# Set-Cookie attributes jinke naam/flags safe hain. Unknown attributes ko safe_raw mein nahi lete:
# malformed header ka `; session=SECRET` hissa attribute jaisa dikhta hai, par asal mein value hota hai.
_SAFE_COOKIE_ATTRS = {"secure", "httponly", "samesite", "path", "domain", "max-age", "expires"}
_SAMESITE_VALUES = {"lax", "strict", "none"}

# RFC 2965 ka purana `Set-Cookie2` bhi ek cookie header hai (value + attributes). Iski value ko bhi
# Set-Cookie jaisa hi redact karte hain -- warna purana server session token JSON report mein bhej deta hai.
_COOKIE_HEADERS = {"set-cookie", "set-cookie2"}


def _is_cookie_header(name: str) -> bool:
    """Header cookie header hai? (aage-peeche ki whitespace ignore karke, case-insensitive)"""
    return (name or "").strip().lower() in _COOKIE_HEADERS


def _cookie_segments(raw: str) -> list[str]:
    """Set-Cookie ko `;` pe todo, par quoted value ke andar wale `;` ko chhodo.

    RFC 6265 kehta hai value mein `;` nahi hota, lekin asli servers bhejte hain (`sess="a; b"`).
    Quote ke andar backslash escape bhi honour karte hain. Agar quote band hi nahi hua to poora
    baaki hissa value maana jata hai -- safe side, kuch bhi attribute ban ke leak na ho.
    """
    parts: list[str] = []
    buf: list[str] = []
    quoted = False
    escaped = False
    for ch in raw:
        if escaped:
            buf.append(ch)
            escaped = False
        elif quoted and ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == '"':
            buf.append(ch)
            quoted = not quoted
        elif ch == ";" and not quoted:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def parse_set_cookie(raw: str) -> dict:
    parts = _cookie_segments(raw)
    head = parts[0].strip()
    if "=" in head:
        name, _, value = head.partition("=")
        name = name.strip()
        safe_head = f"{name}=<{len(value)} chars hidden>"
    else:
        # `= ` hi nahi: value nahi hai, isliye jhoothi "0 chars hidden" line bhi nahi.
        name = head
        safe_head = name

    flags: list[str] = []
    samesite = None
    safe_attrs: list[str] = []
    for part in parts[1:]:
        key, sep, val = part.strip().partition("=")
        key_l = key.strip().lower()
        if key_l not in _SAFE_COOKIE_ATTRS:
            continue                                  # unknown -> drop, kabhi echo nahi
        val = val.strip()
        if key_l == "samesite":
            if val.lower() in _SAMESITE_VALUES:
                samesite = val
                safe_attrs.append(f"SameSite={val}")
            else:
                safe_attrs.append("SameSite")
        elif key_l in ("secure", "httponly"):
            flags.append(key_l)
            safe_attrs.append("Secure" if key_l == "secure" else "HttpOnly")
        elif sep:
            safe_attrs.append(f"{key.strip()}={val}")
        else:
            safe_attrs.append(key.strip())

    safe_raw = "; ".join([safe_head] + safe_attrs)
    return {"name": name, "flags": flags, "samesite": samesite, "raw": safe_raw, "_orig": raw}


def _decode_body(body: bytes, encoding: str | None) -> tuple[bytes | None, str | None]:
    """Content-Encoding ko decode karo; output ko snippet limit pe cap karo (C10).

    Server `Accept-Encoding: identity` ignore kar sakta hai. Pehle gzip bytes UTF-8 text samajh ke
    mojibake snippet banti thi. `decompressobj(..., max_length)` decompression bomb se bhi bachata hai
    aur adhoora (2 KB tak) compressed body bhi handle karta hai.

    Stacked encodings (`gzip, br`) decode nahi karte: sirf pehle wale ko kholna aadhi decoded mojibake
    deta hai, isliye saaf note ke saath snippet skip hota hai.
    """
    encs = [e.strip().lower() for e in (encoding or "").split(",") if e.strip()]
    if not encs or encs == ["identity"]:
        return body, None
    if len(encs) > 1:
        return None, f"body has stacked content-encodings ({', '.join(encs)}); snippet skipped"
    enc = encs[0]
    if enc in ("gzip", "x-gzip"):
        wbits = 16 + zlib.MAX_WBITS
    elif enc == "deflate":
        # RFC 9110: zlib wrapper common hai, par kuch servers raw deflate bhejte hain.
        for bits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompressobj(bits).decompress(body, SNIPPET_BYTES), None
            except zlib.error:
                continue
        return None, "body was deflate-compressed but could not be decoded"
    else:
        return None, f"body is {enc}-encoded; snippet skipped"
    try:
        return zlib.decompressobj(wbits).decompress(body, SNIPPET_BYTES), None
    except zlib.error:
        return None, "body was gzip-compressed but could not be decoded"


def _snippet(body: bytes, content_type: str | None, content_encoding: str | None = None) -> tuple[str | None, str | None]:
    """Text body ka safe snippet (max SNIPPET_BYTES decoded). (snippet, note) do."""
    ct = (content_type or "").lower()
    if not body or not any(t in ct for t in ("text", "json", "xml", "javascript")):
        return None, None
    data, note = _decode_body(body, content_encoding)
    if data is None:
        return None, note
    return data.decode("utf-8", errors="replace"), note


def _open(address: str, port: int, deadline: float) -> socket.socket:
    """Ek connection kholo; IP literal (mapped/scoped included) ke liye family khud chuno (C8).

    Hostname ho to `create_connection` system resolver use karta hai (redirect hops ke liye). IP literal
    ho to `getaddrinfo`/AF_INET6 ka implicit behaviour avoid karte hain, kyunki IPv4-mapped address
    Windows pe AF_INET6 socket se connect nahi hota.
    """
    if not tcp_layer.is_ip_literal(address):
        return socket.create_connection((address, port), timeout=_budget(deadline))
    family, addr = tcp_layer.socket_address(address)
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(_budget(deadline))
        sock.connect((addr, port))
    except BaseException:
        sock.close()
        raise
    return sock


def _fetch(url: str, pinned_ip: str | None, deadline: float, ctx: ssl.SSLContext | None) -> dict:
    """Ek hop. `deadline` absolute hai: connect, TLS wrap aur request sab ko sirf bacha hua time milta hai."""
    u = urlsplit(url)
    https = u.scheme == "https"
    host = u.hostname
    port = _port_for(u, (u.scheme or "").lower())
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")

    t0 = time.perf_counter()
    raw = _open(pinned_ip or host, port, deadline)
    try:
        raw.settimeout(_budget(deadline))          # connect ke baad: sirf bacha hua time
        # C4: IP literal pe bhi asli address diya jaata hai (verification ke liye zaroori); OpenSSL IP
        # ke liye SNI bhejta hi nahi, hostname pe normal SNI jaata hai.
        sock = (ctx.wrap_socket(raw, server_hostname=tls_layer.server_name(host))
                if https else raw)
    except BaseException:
        raw.close()
        raise
    connect_ms = _ms(t0)
    peer = sock.getpeername()[0]

    try:
        conn = (http.client.HTTPSConnection(host, port, timeout=_budget(deadline), context=ctx) if https
                else http.client.HTTPConnection(host, port, timeout=_budget(deadline)))
    except BaseException:
        sock.close()
        raise
    conn.sock = sock  # apna socket do: connect ki jagah (pinned IP + verified TLS)
    try:
        sock.settimeout(_budget(deadline))         # request + response ke liye sirf bacha hua time
        t1 = time.perf_counter()
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*",
                                           "Accept-Encoding": "identity", "Connection": "close"})
        resp = conn.getresponse()
        ttfb_ms = _ms(t1)
        raw_headers = resp.getheaders()
        cookies = [parse_set_cookie(v) for k, v in raw_headers if _is_cookie_header(k)]
        # Cookie header ki VALUE headers list mein bhi nahi rakhte (session token leak ho sakta hai, report share hoti hai).
        # Set-Cookie2 bhi wahi treatment paata hai (purana RFC 2965 server).
        safe_by_raw = {c["_orig"]: c["raw"] for c in cookies}
        headers = [[k, safe_by_raw.get(v, v) if _is_cookie_header(k) else v] for k, v in raw_headers]
        try:
            body = resp.read(SNIPPET_BYTES)
        except Exception:
            body = b""
        ctype = resp.getheader("Content-Type")
        snippet, body_note = _snippet(body, ctype, resp.getheader("Content-Encoding"))
        return {
            "url": url, "ip": peer, "status": resp.status, "reason": resp.reason,
            "http_version": "HTTP/1.0" if resp.version == 10 else "HTTP/1.1",
            "connect_ms": connect_ms, "ttfb_ms": ttfb_ms, "total_ms": _ms(t0),
            "headers": headers,
            "cookies": [{k: v for k, v in c.items() if k != "_orig"} for c in cookies],
            "body_snippet": snippet, "body_note": body_note,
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


class _BadRedirect(ValueError):
    """URL parse/validation failure. Caller isse BAD_REDIRECT layer failure banata hai, traceback nahi."""


def _port_for(u, scheme: str) -> int:
    """URL ka port, `None` (likha hi nahi) aur `0` (invalid) ko alag rakh ke.

    `u.port or default` likhna galat tha: `urlsplit` port `0`/`00` ko accept karta hai (sirf >65535
    ValueError deta hai), aur `0` falsy hone se redirect chupchap default port pe "repair" ho jaata --
    yaani ek follow-na-ho-sakne wala redirect ALL GOOD ban sakta tha. Ab 1-65535 ke bahar har port
    `_BadRedirect` hai.
    """
    raw = u.port                             # out-of-range (>65535) pe urlsplit ValueError deta hai
    port = (443 if scheme == "https" else 80) if raw is None else raw
    if not 1 <= port <= 65535:
        raise _BadRedirect(f"invalid port {port} (must be between 1 and 65535)")
    return port


def _parse_hop_url(url: str) -> tuple[str, str, str, int]:
    """URL ko validate karke (scheme, host, port, https) do.

    `urlsplit(...).port` out-of-range port pe ValueError deta hai aur malformed IPv6 pe urlsplit khud
    ValueError deta hai. Ye saare errors caller ke liye `_BadRedirect` hain: server-controlled Location
    kabhi CLI crash nahi kar sakta.
    """
    try:
        u = urlsplit(url)
        scheme = (u.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise _BadRedirect(f"unsupported URL scheme {u.scheme!r} (only http and https can be traced)")
        host = u.hostname
        if not host:
            raise _BadRedirect("URL has no host")
        port = _port_for(u, scheme)
    except _BadRedirect:
        raise
    except ValueError as exc:
        raise _BadRedirect(f"invalid URL ({exc})") from exc
    return scheme, host, port, scheme == "https"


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
    deadline = started + timeout          # poora redirect chain isi budget mein

    def finish(ok: bool, kind: str | None, message: str | None) -> LayerResult:
        final = next((h for h in reversed(hops) if "status" in h), None)
        data = {"hops": hops, "redirect_count": max(0, len([h for h in hops if h.get("status") in REDIRECT_CODES])),
                "final_url": final["url"] if final else None,
                "final_status": final["status"] if final else None, "warnings": warnings}
        return LayerResult(layer=LAYER, ok=ok, duration_ms=_ms(started), data=data,
                           error=f"{kind}: {message}" if kind else None, error_kind=kind)

    def bad_redirect(url: str, message: str, context: str | None = None) -> LayerResult:
        """Follow na ho sakne wala redirect: failed hop + normal LayerResult (koi exception nahi)."""
        hops.append({"url": url, "error": "BAD_REDIRECT", "message": message})
        detail = f"{message} (hop {len(hops)}: {url})"
        if context:
            detail += f" [redirected from {context}]"
        return finish(False, "BAD_REDIRECT", detail)

    for _ in range(max_redirects + 1):
        try:
            scheme, host, port, https = _parse_hop_url(url)
        except _BadRedirect as exc:
            return bad_redirect(url, f"cannot follow this redirect target: {exc}")

        if https and ctx is None:
            try:
                ctx = tls_layer.load_verify_context(cafile)
            except tls_layer.CAFileError as exc:      # C1: galat --cafile = layer error, traceback nahi
                hops.append({"url": url, "error": "BAD_CAFILE", "message": str(exc)})
                return finish(False, "BAD_CAFILE", f"{exc} (hop {len(hops)}: {url})")
        pinned = first_ip if (scheme, (host or "").lower(), port) == origin else None
        budget = deadline - time.perf_counter()
        if budget <= 0:
            message = "the per-layer time budget ran out before this redirect hop"
            hops.append({"url": url, "error": "TIMEOUT", "message": message})
            return finish(False, "TIMEOUT", f"{message} (hop {len(hops)}: {url})")
        hop_start = time.perf_counter()
        try:
            hop = _fetch(url, pinned, deadline, ctx)
        except Exception as exc:
            kind, message = classify_hop_error(exc, host)
            hops.append({"url": url, "error": kind, "message": message, "total_ms": _ms(hop_start)})
            return finish(False, kind, f"{message} (hop {len(hops)}: {url})")
        hops.append(hop)

        loc = hop["location"]
        if hop["status"] in REDIRECT_CODES:
            loc = (loc or "").strip()
            if not loc:
                return bad_redirect(
                    hop["url"], f"{hop['status']} redirect without a usable Location header")
            nxt = loc
            try:
                nxt = urldefrag(urljoin(url, loc))[0]
                _parse_hop_url(nxt)
            except (_BadRedirect, ValueError) as exc:
                return bad_redirect(nxt, f"redirect target is not a usable http(s) URL: {exc}", context=url)
            if scheme == "https" and urlsplit(nxt).scheme == "http":
                warnings.append(f"HTTPS -> HTTP downgrade redirect: {url} -> {nxt}")
            if nxt in seen:
                return finish(False, "REDIRECT_LOOP", f"redirects back to an earlier URL: {nxt}")
            seen.add(nxt)
            url = nxt
            continue
        if 300 <= hop["status"] < 400:
            # C2: 300/304/305/306 ko tool follow nahi karta, par "ALL GOOD" kehna jhooth hoga.
            message = (f"{hop['status']} {hop.get('reason') or ''}".strip() +
                       " is a redirect this tool does not follow, so there is nothing to trace past it")
            hops.append({"url": hop["url"], "error": "UNFOLLOWED_REDIRECT", "message": message})
            return finish(False, "UNFOLLOWED_REDIRECT", f"{message} (hop {len(hops)}: {hop['url']})")
        break
    else:
        return finish(False, "TOO_MANY_REDIRECTS", f"more than {max_redirects} redirects")

    final = hops[-1]
    if final["status"] >= 400:
        return finish(False, f"HTTP_{final['status']}", f"{final['status']} {final['reason']}".strip())
    return finish(True, None, None)
