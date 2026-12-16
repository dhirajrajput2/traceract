"""Stage 1 - DNS layer.

Browser ko sabse pehle IP chahiye. Ye layer wahi karti hai aur saath mein
detection ke liye raw data bhi bachati hai:
  - A (IPv4) + AAAA (IPv6) records
  - CNAME chain  (www.site.com -> site.cdn.net -> ...)   -> CDN ka pehla sabut
  - NS records of the zone                               -> DNS provider (Cloudflare etc.)
  - kaunsa resolver use hua, har query ka time

File ka naam `dns_layer.py` isliye ki `dns` naam dnspython library ka hai, takra jata.

KNOWN GAP: dnspython seedha DNS server se poochta hai. OS cache, hosts file aur
browser ka DoH bypass hota hai, isliye kabhi browser se farak aa sakta hai.
"""
from __future__ import annotations

import ipaddress
import time

import dns.exception
import dns.rdatatype
import dns.resolver

from ..models import LayerResult, Target

LAYER = "dns"
DEFAULT_TIMEOUT = 5.0

# Dono queries fail hon to kaunsa error report karein: list mein jo pehle woh jeetta hai.
_FAILURE_PRIORITY = ["NXDOMAIN", "SERVFAIL", "TIMEOUT", "NODATA", "ERROR"]


def _classify(exc: Exception) -> tuple[str, str]:
    """dnspython exception -> (short code, human reason). Verdict engine isi code pe chalega."""
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return "NXDOMAIN", "domain does not exist"
    if isinstance(exc, dns.resolver.NoAnswer):
        return "NODATA", "domain exists but has no record of this type"
    if isinstance(exc, dns.resolver.NoNameservers):
        return "SERVFAIL", "resolver returned an error (SERVFAIL/REFUSED): broken nameserver or DNSSEC failure"
    if isinstance(exc, dns.exception.Timeout):
        return "TIMEOUT", "resolver did not answer in time"
    return "ERROR", f"{type(exc).__name__}: {exc}"


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def _remaining(deadline: float) -> float:
    """Layer ke budget mein kitna time bacha hai (seconds)."""
    return max(0.0, deadline - time.perf_counter())


def _addr(ip: str) -> dict:
    return {"ip": ip, "family": "IPv6" if ipaddress.ip_address(ip).version == 6 else "IPv4"}


def _cname_chain(answer) -> list[dict]:
    """Answer section mein jitne CNAME hop hain, order mein."""
    chain = []
    for rrset in answer.response.answer:
        if rrset.rdtype == dns.rdatatype.CNAME:
            for rdata in rrset:
                chain.append(
                    {
                        "name": rrset.name.to_text(omit_final_dot=True),
                        "target": rdata.target.to_text(omit_final_dot=True),
                    }
                )
    return chain


def _query(resolver, name: str, rdtype: str, lifetime: float | None = None) -> dict:
    """Ek DNS query. Kabhi raise nahi karta -- result dict mein ok/kind/message hota hai.

    `lifetime` diya to wahi per-query budget use hota hai (layer deadline ke andar rehne ke liye);
    nahi diya to resolver ka apna default.
    """
    start = time.perf_counter()
    kwargs = {} if lifetime is None else {"lifetime": max(lifetime, 0.001)}
    try:
        answer = resolver.resolve(name, rdtype, **kwargs)
    except dns.exception.DNSException as exc:
        kind, message = _classify(exc)
        return {
            "rdtype": rdtype, "ok": False, "ms": _ms(start), "kind": kind,
            "message": message, "records": [], "cname_chain": [], "ttl": None,
        }
    return {
        "rdtype": rdtype,
        "ok": True,
        "ms": _ms(start),
        "kind": None,
        "message": None,
        "records": [rdata.to_text().rstrip(".") for rdata in answer],
        "cname_chain": _cname_chain(answer),
        "ttl": answer.rrset.ttl if answer.rrset is not None else None,
        # jawab kis naam ka hai? CNAME follow hua ho toh queried naam se alag hoga (NS ke liye zaroori)
        "owner": answer.rrset.name.to_text().rstrip(".").lower() if answer.rrset is not None else None,
    }


def _find_nameservers(resolver, host: str, deadline: float) -> dict:
    """NS record sirf zone ke apex pe milta hai (example.com pe, www.example.com pe nahi).
    Isliye host se shuru karke ek-ek label upar chadho jab tak NS mil jaye.
    Bare TLD (.com) ko query nahi karte.

    Har NS query ko sirf layer ke bache hue budget ka hissa milta hai: slow resolver pe walk
    `--timeout` se aage nahi jaata.
    """
    labels = host.rstrip(".").split(".")
    start = time.perf_counter()
    for i in range(len(labels) - 1):
        budget = _remaining(deadline)
        if budget <= 0:
            break
        zone = ".".join(labels[i:])
        result = _query(resolver, zone, "NS", lifetime=budget)
        # www.github.com CNAME hai: uska NS-query CNAME follow karke github.com ke NS laata hai.
        # Owner name queried zone se match na kare toh ye us zone ka apex nahi hai, upar chadho.
        if result["ok"] and result.get("owner") in (None, zone.lower()):
            return {"zone": zone, "nameservers": sorted(result["records"]), "ns_ms": _ms(start)}
    return {"zone": None, "nameservers": [], "ns_ms": _ms(start)}


def _merge_chains(*chains: list[dict]) -> list[dict]:
    seen, merged = set(), []
    for chain in chains:
        for hop in chain:
            key = (hop["name"], hop["target"])
            if key not in seen:
                seen.add(key)
                merged.append(hop)
    return merged


def _summary(q: dict) -> dict:
    return {k: q[k] for k in ("ok", "ms", "kind", "ttl") if k in q} | (
        {"skipped": True} if q.get("skipped") else {}
    )


def run(target: Target, timeout: float = DEFAULT_TIMEOUT, resolver=None, prior=None) -> LayerResult:
    # IP literal ko DNS nahi chahiye -- browser bhi seedha connect karta hai.
    if target.host_is_ip:
        return LayerResult(
            layer=LAYER,
            ok=True,
            duration_ms=0.0,
            data={
                "skipped": True,
                "reason": "host is already an IP address, no DNS needed",
                "addresses": [_addr(target.host)],
            },
        )

    # `resolver` parameter tests ke liye hai (fake resolver inject kar sakte hain).
    if resolver is None:
        try:
            resolver = dns.resolver.Resolver()
        except dns.resolver.NoResolverConfiguration:
            return LayerResult(
                layer=LAYER, ok=False,
                error="NO_RESOLVER: no DNS resolver configured on this machine",
                error_kind="NO_RESOLVER",
            )
        resolver.timeout = min(2.0, timeout)  # ek nameserver ko kitna wait
        resolver.lifetime = timeout           # ek query ka total time

    started = time.perf_counter()
    deadline = started + timeout          # poore layer ka budget, sirf ek query ka nahi
    a = _query(resolver, target.host, "A", lifetime=_remaining(deadline))
    if a["kind"] in ("NXDOMAIN", "TIMEOUT"):
        # Naam hi nahi hai / resolver hi dead hai: AAAA bhi wahi jawab dega, wait mat karo.
        aaaa = {**a, "rdtype": "AAAA", "ms": 0.0, "skipped": True}
    else:
        aaaa = _query(resolver, target.host, "AAAA", lifetime=_remaining(deadline))
    resolve_ms = _ms(started)  # browser jise "DNS time" kehta hai: sirf A+AAAA

    addresses = [_addr(ip) for ip in a["records"]] + [_addr(ip) for ip in aaaa["records"]]
    chain = _merge_chains(a["cname_chain"], aaaa["cname_chain"])

    warnings = []
    if addresses:
        for q in (a, aaaa):
            # NODATA normal hai (IPv6 nahi hai). Baaki failures ek family pe ho aur doosri chale = suspicious.
            if not q["ok"] and q["kind"] != "NODATA":
                warnings.append(f"{q['rdtype']} lookup failed ({q['kind']}) but the other family worked")

    # NS best-effort hai (detection ke liye). Resolver dead ho to time waste mat karo.
    failed_kinds = [q["kind"] for q in (a, aaaa) if not q["ok"]]
    if "TIMEOUT" in failed_kinds and not addresses:
        ns = {"zone": None, "nameservers": [], "ns_ms": 0.0}
    else:
        ns = _find_nameservers(resolver, target.host, deadline)

    data = {
        "resolver": list(getattr(resolver, "nameservers", [])),
        "queries": {"A": _summary(a), "AAAA": _summary(aaaa)},
        "addresses": addresses,
        "cname_chain": chain,
        "canonical_name": chain[-1]["target"] if chain else target.host,
        "zone": ns["zone"],
        "nameservers": ns["nameservers"],
        "ns_ms": ns["ns_ms"],
        "resolve_ms": resolve_ms,     # sirf A+AAAA (browser ka "DNS time"); duration poore layer ka wall time hai
        "warnings": warnings,
    }

    if addresses:
        return LayerResult(layer=LAYER, ok=True, duration_ms=_ms(started), data=data)

    kinds = {q["kind"]: q["message"] for q in (a, aaaa) if not q["ok"]}
    kind = next(k for k in _FAILURE_PRIORITY if k in kinds) if any(k in kinds for k in _FAILURE_PRIORITY) else "ERROR"
    message = kinds.get(kind, "unknown DNS failure")
    return LayerResult(
        layer=LAYER, ok=False, duration_ms=_ms(started), data=data,
        error=f"{kind}: {message}", error_kind=kind,
    )
