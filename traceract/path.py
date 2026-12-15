"""Stage 8a: path map. Evidence + layer results -> "You -> DNS -> Edge: cloudflare -> Proxy: nginx? -> Origin".

Imaandari ke rules:
  * Har node ke saath confidence: koi marker nahi = high, '?' = medium, '??' = low (andaaza).
  * Same tier ke andar ka ORDER maalum nahi hota (jaise nginx aur varnish mein kaun pehle): alphabetical hai.
  * Origin hamesha "not directly visible" hai jab tak kisi signature ne usse origin role ke saath na dikhaya ho.
  * Fail hui layer ke baad ka raasta dikhaya nahi jaata: wahan "x <LAYER> FAIL" hota hai.
"""
from __future__ import annotations

from dataclasses import dataclass

from .models import Evidence, LayerResult

_RANK = {"high": 3, "medium": 2, "low": 1}
_MARK = {"high": "", "medium": "?", "low": "??"}
# (tier ka naam, kaunse roles us tier mein aate hain) -- upar wali tier pehle (bahar se andar)
_TIERS = [("Edge", {"cdn", "waf"}), ("LB", {"load-balancer"}), ("Proxy", {"reverse-proxy"}), ("Origin", {"origin"})]
_BY_RANK = {3: "high", 2: "medium", 1: "low"}
LEGEND = "no marker = high confidence, ? = medium, ?? = low (a guess). Order inside one tier is not known."


@dataclass
class PathNode:
    kind: str                      # you | dns | edge | lb | proxy | origin | firewall | stop
    label: str
    confidence: str | None = None


def role_marker(conf: str, best: str) -> str:
    """Role ka marker, sirf tab jab wo uske component ki best confidence se kam ho (warna node ka marker kaafi hai)."""
    return _MARK[conf] if _RANK[conf] < _RANK[best] else ""


def _components(evidence: list[Evidence]) -> dict[str, dict]:
    """component -> {'roles': set, 'role_conf': {role: best confidence}, 'dns_provider': bool} (firewall alag hai)."""
    out: dict[str, dict] = {}
    for e in evidence:
        if e.role == "firewall":
            continue
        c = out.setdefault(e.component, {"roles": set(), "role_conf": {}, "dns_provider": False})
        if e.role == "dns-provider":
            c["dns_provider"] = True
            continue
        c["roles"].add(e.role)
        if _RANK[e.confidence] > _RANK.get(c["role_conf"].get(e.role), 0):
            c["role_conf"][e.role] = e.confidence
    return out


def build_path(results: list[LayerResult], evidence: list[Evidence]) -> list[PathNode]:
    by = {r.layer: r for r in results}
    comps = _components(evidence)
    nodes = [PathNode("you", "You")]

    providers = sorted(n for n, c in comps.items() if c["dns_provider"])
    dns = by.get("dns")
    if dns is not None and not dns.ok:
        return nodes + [PathNode("stop", f"x DNS FAIL ({dns.error_kind})")]
    nodes.append(PathNode("dns", "DNS" + (f" ({', '.join(providers)})" if providers else "")))

    for tier, roles in _TIERS[:3]:
        for name in sorted(n for n, c in comps.items() if c["roles"] & roles and not (
                tier != "Edge" and c["roles"] & _TIERS[0][1])):
            c = comps[name]
            here = c["roles"] & roles
            # node ki confidence = isi tier ke roles mein sabse mazboot; baaki tier ke roles ka isse lena-dena nahi
            tier_conf = _BY_RANK[max(_RANK[c["role_conf"][r]] for r in here)]
            # [cdn, waf?]: kamzor role apna alag marker leta hai, taaki 'waf' bhi cdn jitna pakka na lage
            shown = [r + role_marker(c["role_conf"][r], tier_conf) for r in sorted(here)] if tier == "Edge" else []
            nodes.append(PathNode(tier.lower(), f"{tier}: {name}{_MARK[tier_conf]}" +
                                  (f" [{', '.join(shown)}]" if shown else ""), tier_conf))

    fw = [e for e in evidence if e.role == "firewall"]
    failed = next((r for r in results if not r.ok), None)
    if failed is not None:
        if failed.layer == "tcp" and fw:
            nodes.append(PathNode("firewall", "Firewall??", "low"))
        nodes.append(PathNode("stop", f"x {failed.layer.upper()} FAIL ({failed.error_kind})"))
        return nodes

    origin = sorted(n for n, c in comps.items() if "origin" in c["roles"])
    if origin:
        for name in origin:
            conf = comps[name]["role_conf"]["origin"]
            nodes.append(PathNode("origin", f"Origin: {name}{_MARK[conf]}", conf))
    else:
        nodes.append(PathNode("origin", "Origin (not directly visible)"))
    return nodes


def format_path(nodes: list[PathNode]) -> str:
    return " -> ".join(n.label for n in nodes)
