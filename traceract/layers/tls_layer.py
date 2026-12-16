"""Stage 3: TLS. Handshake time, version, cipher, ALPN, certificate, aur verification verdict.

Concept (ye TLS ka asli trick hai):
  Python ki ssl default mein verify karti hai, aur verify FAIL hone pe cert ke details deti hi
  nahi (sirf exception). Isliye hum DO handshake karte hain:

    Pass 1  verify OFF  -> kuch bhi cert ho, handshake poora hota hai -> cert nikalo, parse karo
                           (version, cipher, ALPN, timing, issuer, SAN, expiry sab yahin se)
    Pass 2  verify ON   -> OpenSSL ka verdict: expired? hostname mismatch? untrusted? self-signed?

  Dono ko jodke: "cert ye hai" + "isliye reject hua". Verify fail ho toh bhi cert ka data data{} mein rehta hai.

Limits (jaan-boojh ke likhe):
  * OpenSSL sirf PEHLI error batata hai. Cert expired AUR hostname galat ho toh ek hi dikhegi.
  * Python 3.12 ka stdlib sirf leaf (server cert) deta hai, poori chain nahi. Chain dikhana v2 mein.
  * Sirf ek IP pe handshake hota hai (jo TCP layer mein connect hua tha).
"""
from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import time
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from ..models import LayerResult, Target

LAYER = "tls"

# OpenSSL X509_V_ERR_* code -> (our machine code, human message)
_VERIFY_CODES = {
    10: ("CERT_EXPIRED", "certificate has expired (not renewed?)"),
    9: ("CERT_NOT_YET_VALID", "certificate is not valid yet (check server/client clock)"),
    18: ("SELF_SIGNED", "self-signed certificate: nobody trusted signed it"),
    19: ("SELF_SIGNED_IN_CHAIN", "chain ends in a self-signed root that is not trusted"),
    20: ("UNTRUSTED_ISSUER", "issuer unknown: untrusted CA, OR server forgot to send the intermediate cert"),
    21: ("UNTRUSTED_ISSUER", "could not verify leaf signature: usually an incomplete chain (missing intermediate)"),
    62: ("HOSTNAME_MISMATCH", "certificate is valid, but not for this hostname (wrong SAN or wrong SNI)"),
    64: ("HOSTNAME_MISMATCH", "certificate does not cover this IP address"),
    23: ("CERT_REVOKED", "certificate was revoked"),
}


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def _name_attr(name: x509.Name, oid) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    return attrs[0].value if attrs else None


def match_san(host: str, dns_names: list[str], ip_names: list[str]) -> bool:
    """Hostname cert ke SAN se match karta hai? (wildcard sirf ek label cover karta hai)"""
    try:
        want_ip = ipaddress.ip_address(host)
        return any(ipaddress.ip_address(i) == want_ip for i in ip_names)
    except ValueError:
        pass
    host = host.lower().rstrip(".")
    for pat in dns_names:
        pat = pat.lower().rstrip(".")
        if pat == host:
            return True
        if pat.startswith("*.") and host.count(".") == pat.count(".") and host.endswith(pat[1:]):
            return True  # *.example.com -> a.example.com, par a.b.example.com nahi
    return False


def _key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    k = cert.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        return "RSA", k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"EC ({k.curve.name})", k.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(k).__name__, None


def parse_cert(der: bytes, host: str) -> dict:
    cert = x509.load_der_x509_certificate(der)
    dns_names, ip_names = [], []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns_names = san.get_values_for_type(x509.DNSName)
        ip_names = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    key_type, key_bits = _key_info(cert)
    return {
        "subject_cn": _name_attr(cert.subject, NameOID.COMMON_NAME),
        "issuer_cn": _name_attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "self_issued": cert.subject == cert.issuer,
        "san_dns": dns_names,
        "san_ip": ip_names,
        "san_matches_host": match_san(host, dns_names, ip_names),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": (not_after - datetime.now(timezone.utc)).days,
        "serial": format(cert.serial_number, "x"),
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "key_type": key_type,
        "key_bits": key_bits,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def classify_exc(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "TIMEOUT", "handshake did not finish in time (server accepted TCP but stalled)"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return _VERIFY_CODES.get(exc.verify_code, ("CERT_ERROR", exc.verify_message or str(exc)))
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "RESET", "connection reset during handshake: server/firewall killed it (SNI or TLS-version block?)"
    if isinstance(exc, ssl.SSLError):
        reason = getattr(exc, "reason", None) or str(exc)
        return "HANDSHAKE_FAILED", f"TLS handshake failed ({reason}); port may not speak TLS, or version/cipher mismatch"
    return "ERROR", f"{type(exc).__name__}: {exc}"


def _set_budget(sock: socket.socket, deadline: float) -> None:
    """Socket ko sirf layer deadline ka bacha hua time do. Budget khatam = timeout (hang nahi)."""
    left = deadline - time.perf_counter()
    if left <= 0:
        raise socket.timeout("the layer time budget ran out")
    sock.settimeout(left)


def _handshake(ip: str, port: int, host: str, host_is_ip: bool, ctx: ssl.SSLContext, deadline: float):
    """TCP connect + TLS handshake. (ssl_socket, handshake_ms) ya exception.

    `deadline` absolute `perf_counter` value hai. Connect aur handshake do alag blocking operations
    hain: dono ko poora timeout dena layer budget ko ~2x tod deta tha. Isliye dono se pehle budget
    dobara napa jaata hai.
    """
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    try:
        _set_budget(raw, deadline)
        raw.connect((ip, port))
        _set_budget(raw, deadline)          # connect ke baad: handshake ko sirf bacha hua time
        # SNI: IP literal pe SNI nahi bhejte (standard nahi hai), hostname pe bhejte hain.
        tls = ctx.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False)
    except BaseException:
        raw.close()
        raise
    start = time.perf_counter()
    try:
        tls.do_handshake()
    except BaseException:
        tls.close()
        raise
    return tls, _ms(start)


def run(target: Target, timeout: float = 5.0, prior: list[LayerResult] | None = None,
        cafile: str | None = None) -> LayerResult:
    if target.scheme != "https":
        return LayerResult(layer=LAYER, ok=True,
                           data={"skipped": True, "reason": "plain http: no TLS on this connection"})

    tcp = next((r for r in (prior or []) if r.layer == "tcp"), None)
    ip = tcp.data.get("connected_ip") if tcp else None
    if not ip:
        return LayerResult(layer=LAYER, ok=False, error="NO_CONNECTION: TCP gave no connected IP",
                           error_kind="NO_CONNECTION")

    # ---- Pass 1: verify OFF -> cert aur connection details nikalo ----
    loose = ssl.create_default_context()
    loose.check_hostname = False          # pehle check_hostname off, tabhi verify_mode NONE set ho sakta hai
    loose.verify_mode = ssl.CERT_NONE
    loose.set_alpn_protocols(["h2", "http/1.1"])
    started = time.perf_counter()
    deadline = started + timeout          # dono handshakes isi ek layer budget mein
    try:
        tls, hs_ms = _handshake(ip, target.port, target.host, target.host_is_ip, loose, deadline)
    except Exception as exc:
        kind, message = classify_exc(exc)
        return LayerResult(layer=LAYER, ok=False, duration_ms=_ms(started), data={"ip": ip},
                           error=f"{kind}: {message}", error_kind=kind)
    try:
        der = tls.getpeercert(binary_form=True)
        cipher = tls.cipher()
        data = {
            "ip": ip,
            "handshake_ms": hs_ms,
            "tls_version": tls.version(),
            "cipher": {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]},
            "alpn": tls.selected_alpn_protocol(),
            "sni_sent": target.host,
            "cert": parse_cert(der, target.host) if der else None,
        }
    finally:
        tls.close()

    # ---- Pass 2: verify ON -> OpenSSL ka verdict ----
    # Pass 2 ek NAYA connection hai. Network flaky ho toh wo atak sakta hai, aur wo "cert kharab hai"
    # nahi, "verdict nahi mil paya" hai. Isliye non-cert errors pe ek baar retry, phir bhi na bane toh
    # VERIFY_INCONCLUSIVE (cert ka data bacha rehta hai, par koi jhootha cert-verdict nahi).
    strict = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    last_kind, last_message = "ERROR", ""
    for _attempt in range(2):
        if deadline - time.perf_counter() <= 0:
            last_kind = "TIMEOUT"
            last_message = "the layer time budget ran out before the verification handshake"
            break
        try:
            tls2, _ = _handshake(ip, target.port, target.host, target.host_is_ip, strict, deadline)
            tls2.close()
            data["verified"] = True
            return LayerResult(layer=LAYER, ok=True, duration_ms=_ms(started), data=data)
        except ssl.SSLCertVerificationError as exc:      # asli cert verdict: retry ka matlab nahi
            kind, message = classify_exc(exc)
            data["verified"] = False
            data["verify_error"] = {"kind": kind, "message": message}
            return LayerResult(layer=LAYER, ok=False, duration_ms=_ms(started), data=data,
                               error=f"{kind}: {message}", error_kind=kind)
        except Exception as exc:                          # network/handshake problem: ek baar aur try
            last_kind, last_message = classify_exc(exc)

    message = (f"got the certificate, but the verification handshake failed twice "
               f"({last_kind}: network problem, not a certificate verdict)")
    data["verified"] = None
    data["verify_error"] = {"kind": "VERIFY_INCONCLUSIVE", "message": message}
    return LayerResult(layer=LAYER, ok=False, duration_ms=_ms(started), data=data,
                       error=f"VERIFY_INCONCLUSIVE: {message}", error_kind="VERIFY_INCONCLUSIVE")
