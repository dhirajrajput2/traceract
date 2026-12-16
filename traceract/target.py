"""Stage 0 - URL ko Target mein todna.

DNS ka packet nikalne se pehle browser bhi yahi karta hai:
scheme, host, port, path alag karo, aur host ko DNS-safe (ASCII) banao.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from .models import Target

DEFAULT_PORTS = {"http": 80, "https": 443}


class TargetError(ValueError):
    """Input ko Target mein nahi badal sakte. Message user ko dikhane layak hota hai."""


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
        original=raw.strip(),
        scheme=scheme,
        host=host,
        port=port,
        path=parts.path or "/",
        query=parts.query,
        host_is_ip=host_is_ip,
        unicode_host=unicode_host,
    )
