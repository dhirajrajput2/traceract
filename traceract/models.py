"""Shared data shapes. Har layer, detector aur renderer yahi use karte hain."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Target:
    """User ke diye URL ka parsed, normalized form."""

    original: str                      # user ne jo type kiya, par userinfo (user:pass@) hata ke (C7)
    scheme: str                        # "http" | "https"
    host: str                          # ASCII (punycode) host ya IP literal
    port: int
    path: str = "/"
    query: str = ""
    host_is_ip: bool = False
    unicode_host: str | None = None    # host unicode tha to original form yaha

    @property
    def authority(self) -> str:
        # IPv6 ko URL mein [] chahiye: [::1]:8443
        return f"[{self.host}]" if ":" in self.host else self.host

    @property
    def url(self) -> str:
        q = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{self.authority}:{self.port}{self.path}{q}"


@dataclass
class LayerResult:
    """Ek layer (dns/tcp/tls/http) ka poora result.

    Rule: raw data `data` mein save karo, interpretation baad mein hoti hai.
    """

    layer: str
    ok: bool
    duration_ms: float = 0.0
    # NOTE: `data: dict = {}` galat hota -- sab instances ek hi dict share karte.
    # field(default_factory=dict) har instance ko apna naya dict deta hai.
    data: dict = field(default_factory=dict)
    error: str | None = None           # human readable: "NXDOMAIN: domain does not exist"
    error_kind: str | None = None      # machine code: "NXDOMAIN" (verdict engine isse padhega)


@dataclass
class Evidence:
    """Detection ka ek signal (Stage 5 mein use hoga)."""

    component: str      # "cloudflare", "nginx", "aws-alb" ...
    role: str           # cdn | waf | reverse-proxy | load-balancer | firewall | origin
    layer: str          # kis layer pe dikha
    signal: str         # "header cf-ray", "NS *.ns.cloudflare.com" ...
    confidence: str     # high | medium | low
    raw: str = ""       # jo actual value mili
    note: str = ""      # signature ka note: is signal ki limit (jaise "DROP ya host down, prove nahi hota")
    seen: str = ""      # live = rule asli response pe dekha gaya | docs = docs/yaad se, abhi dekha nahi | "" = pata nahi
