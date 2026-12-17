"""Stage 2: TCP. DNS se mile HAR IP pe connect karo, failure ko classify karo.

Concept: connect() = SYN bhejna.
  SYN-ACK wapas  -> port open
  RST wapas      -> host zinda hai, par us port pe koi listen nahi kar raha   -> REFUSED
  kuch bhi nahi  -> packet chupchap DROP hua (firewall?)                      -> TIMEOUT
  ICMP unreachable / route nahi -> raaste mein kisi ne mana kiya              -> UNREACHABLE

TIMEOUT ka matlab "firewall DROP" PROVE nahi hota, sirf infer hota hai (host down ya
packet loss bhi ho sakta hai). Isliye message mein "likely" likha hai.
"""
from __future__ import annotations

import errno
import ipaddress
import socket
import time

from ..models import LayerResult, Target

LAYER = "tcp"

# Windows WSAE* numbers: 10061 refused, 10051 net unreachable, 10065 host unreachable
_REFUSED = {errno.ECONNREFUSED, 10061}
_UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, 10051, 10065}


def classify(exc: BaseException) -> tuple[str, str]:
    """Exception -> (machine code, human message)."""
    code = getattr(exc, "errno", None)
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "TIMEOUT", "no reply before timeout; likely firewall DROP (inferred, not proven)"
    if isinstance(exc, ConnectionRefusedError) or code in _REFUSED:
        return "REFUSED", "RST received: host is reachable but nothing listens on this port"
    if code in _UNREACHABLE:
        return "UNREACHABLE", "no route to host (or a REJECT rule sent ICMP unreachable)"
    return "ERROR", f"{type(exc).__name__}: {exc}"


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def is_ip_literal(host: str) -> bool:
    """Host IP literal hai? (IPv4, IPv6, scoped IPv6, IPv4-mapped sab)"""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def socket_address(ip: str) -> tuple[int, str]:
    """IP -> (socket family, address jo connect ko deni hai).

    C8: `::ffff:127.0.0.1` IPv6 object hai, par Windows pe AF_INET6 socket usse connect nahi kar sakta
    (`WinError 10049`). Aise mapped address ko IPv4 bana ke bhejte hain. Scoped IPv6 (`fe80::1%eth0`)
    AF_INET6 hi rehta hai; `%` socket ke liye zaroori hai.
    """
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return (socket.AF_INET6 if ":" in ip else socket.AF_INET), ip
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        return socket.AF_INET, str(parsed.ipv4_mapped)
    return (socket.AF_INET6 if parsed.version == 6 else socket.AF_INET), ip


def connect_one(ip: str, port: int, timeout: float) -> dict:
    family, address = socket_address(ip)
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)  # timeout ke bina firewall-drop case mein tool hang ho jata hai
    start = time.perf_counter()
    try:
        sock.connect((address, port))
        return {"ip": ip, "ok": True, "ms": _ms(start), "kind": None, "message": None}
    except OSError as exc:
        kind, message = classify(exc)
        return {"ip": ip, "ok": False, "ms": _ms(start), "kind": kind, "message": message}
    finally:
        sock.close()


def run(target: Target, timeout: float = 5.0, prior: list[LayerResult] | None = None) -> LayerResult:
    # DNS ke addresses lo (IP literal ke liye bhi DNS layer ne addresses bhara hai)
    dns_result = next((r for r in (prior or []) if r.layer == "dns"), None)
    ips = [a["ip"] for a in dns_result.data.get("addresses", [])] if dns_result else []
    if not ips:
        return LayerResult(layer=LAYER, ok=False, error="NO_ADDRESS: DNS gave no IPs to connect to",
                           error_kind="NO_ADDRESS")

    started = time.perf_counter()
    # Timeout 0/negative sirf direct API callers de sakte hain (CLI mana karta hai); crash ke bajaye
    # ek chhota sa budget de do taaki pehla attempt ho sake.
    deadline = started + max(timeout, 0.001)   # poore layer ka budget, har address ka alag nahi
    attempts: list[dict] = []
    untried: list[str] = []
    for idx, ip in enumerate(ips):
        budget = deadline - time.perf_counter()
        if budget <= 0:
            untried = ips[idx:]
            break
        attempts.append(connect_one(ip, target.port, budget))
        if attempts[-1]["ok"]:
            # Ek address connect ho gaya: browser bhi ab yahin rukta hai. Baaki IPs try karke
            # `--timeout` ko kai guna lamba karna galat tha.
            untried = ips[idx + 1:]
            break
    total = _ms(started)   # layer ka asli wall time (jo bhi try hua, sab milaake)

    connected = [a for a in attempts if a["ok"]]
    warnings = []
    if connected and len(connected) < len(attempts):
        bad = ", ".join(f"{a['ip']} ({a['kind']})" for a in attempts if not a["ok"])
        warnings.append(f"works on some IPs only (browsers may pick a broken one): {bad}")

    data = {
        "port": target.port,
        "attempts": attempts,
        "untried": untried,
        "connected_ip": connected[0]["ip"] if connected else None,
        "connect_ms": connected[0]["ms"] if connected else None,
        "warnings": warnings,
    }
    if connected:
        return LayerResult(layer=LAYER, ok=True, duration_ms=total, data=data)

    kinds = {a["kind"] for a in attempts}
    kind = kinds.pop() if len(kinds) == 1 else "MIXED"
    message = attempts[0]["message"] if kind != "MIXED" else "different failures on different IPs"
    return LayerResult(layer=LAYER, ok=False, duration_ms=total, data=data,
                       error=f"{kind}: {message}", error_kind=kind)


def probe(host: str, port: int, timeout: float = 5.0) -> dict:
    """Stage 16: --upstream ke liye ek read-only TCP connect. Reachability + failure kind."""
    if is_ip_literal(host):
        result = connect_one(host, port, timeout)
        return {"host": host, "port": port, **result}
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        kind = "DNS_FAIL" if isinstance(exc, socket.gaierror) else "ERROR"
        return {"host": host, "port": port, "ok": False, "ms": 0.0, "kind": kind,
                "message": f"{type(exc).__name__}: {exc}"}
    ip = infos[0][4][0]
    result = connect_one(ip, port, timeout)
    return {"host": host, "port": port, "ip": ip, **result}
