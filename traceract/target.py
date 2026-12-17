"""Stage 0 - URL ko Target mein todna.

DNS ka packet nikalne se pehle browser bhi yahi karta hai:
scheme, host, port, path alag karo, aur host ko DNS-safe (ASCII) banao.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit

from .models import Target

DEFAULT_PORTS = {"http": 80, "https": 443}


class TargetError(ValueError):
    """Input ko Target mein nahi badal sakte. Message user ko dikhane layak hota hai."""


def _validate_host(host: str) -> None:
    """Host mein whitespace/control characters reject karo (C12).

    `urlsplit("https://exa mple.com")` space ko host ka hissa maan leta hai, aur dnspython use
    `exa\\032mple.com.` bana ke query kar deta hai -- browser aisa naam kabhi accept nahi karta. ESC/BEL
    jaise bytes terminal/report tak pahunch sakte hain, isliye yahan hi saaf TargetError dete hain.
    """
    for ch in host:
        if ch.isspace() or ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F:
            raise TargetError(f"invalid hostname {host!r}: whitespace or control character")


def _decode_zone(host: str) -> str:
    """RFC 6874: URL mein IPv6 zone `%` ko `%25` likha jaata hai; socket ko asli `%` chahiye (C8)."""
    return host.replace("%25", "%") if ":" in host else host


def _redacted_original(raw: str, parts) -> str:
    """C7: `user:secret@host` ko report/JSON mein persist mat karo.

    Tool credentials kabhi use nahi karta. `Target.original` sirf serialization ke liye hai, isliye
    userinfo hata dete hain; baaki URL (scheme/host/port/path/query) jaisa typed tha waisa rehta hai --
    scheme-less input ka `https://` humne add kiya tha, wo original mein wapas nahi jaata.
    """
    if parts.username is None and parts.password is None:
        return raw.strip()
    netloc = parts.netloc.rsplit("@", 1)[-1]
    if "://" not in raw.strip():
        suffix = (parts.path or "") + (f"?{parts.query}" if parts.query else "") \
            + (f"#{parts.fragment}" if parts.fragment else "")
        return netloc + suffix
    return urlunsplit(parts._replace(netloc=netloc))


def parse_target(raw: str) -> Target:
    text = (raw or "").strip()
    if not text:
        raise TargetError("empty input - give a URL like https://example.com")

    # "example.com:8443/path" ko urlsplit seedha doge to "example.com" ko scheme maan leta hai.
    # Isliye scheme nahi hai to browser ki tarah https assume karo.
    if "://" not in text:
        text = "https://" + text

    try:
        parts = urlsplit(text)
        port = parts.port  # non-numeric / out-of-range pe ValueError
    except ValueError as exc:
        raise TargetError(f"cannot parse {raw!r}: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise TargetError(f"unsupported scheme {scheme!r} (only http/https)")

    host = parts.hostname  # lowercase + IPv6 ke [] hata ke deta hai
    if not host:
        raise TargetError("no host found in URL")
    # RFC 1034 root label: "www.example.com." wahi naam hai jo "www.example.com" hai. Browser ise
    # normalize karte hain, par OpenSSL SNI/Host header ke liye alag naam hai -> jhoota HOSTNAME_MISMATCH.
    # Sirf EK trailing dot hatao: "a.." invalid hai (empty label), usko normalize karke accept nahi karte.
    if host.endswith("."):
        host = host[:-1]
        if not host or host.endswith("."):
            raise TargetError(f"invalid hostname {host + '.'!r}: empty label")

    _validate_host(host)
    host = _decode_zone(host)          # [fe80::1%25eth0] -> [fe80::1%eth0]

    if port is None:
        port = DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        raise TargetError(f"invalid port {port}")

    try:
        ipaddress.ip_address(host)
        host_is_ip = True
    except ValueError:
        host_is_ip = False

    unicode_host = None
    if not host_is_ip:
        # DNS ko unicode samajh nahi aata. "bücher.de" -> "xn--bcher-kva.de" (punycode)
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise TargetError(f"invalid hostname {host!r}: {exc}") from exc
        if ascii_host != host:
            unicode_host = host
            host = ascii_host

    return Target(
        original=_redacted_original(raw, parts),
        scheme=scheme,
        host=host,
        port=port,
        path=parts.path or "/",
        query=parts.query,
        host_is_ip=host_is_ip,
        unicode_host=unicode_host,
    )
