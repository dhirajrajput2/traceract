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
  * Python 3.12 ka stdlib sirf leaf (server cert) deta hai, poori chain nahi. Python 3.13+ ka
    `get_unverified_chain()` ho toh poori chain dikhti hai, warna output saaf bolta hai ki chain available nahi.
  * Sirf ek IP pe handshake hota hai (jo TCP layer mein connect hua tha).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import socket
import ssl
import time
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from ..models import LayerResult, Target
from . import tcp_layer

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


class CAFileError(ValueError):
    """`--cafile` bundle load nahi hui (C1). Ye user input ki galti hai, program ka bug nahi."""


_DEFAULT_VERIFY_CONTEXT: ssl.SSLContext | None = None


def load_verify_context(cafile: str | None = None) -> ssl.SSLContext:
    """Verifying context; galat/empty PEM pe `CAFileError` (raw `ssl.SSLError` nahi).

    `ssl.create_default_context(cafile=...)` missing/khali/malformed bundle pe `SSLError:
    NO_CERTIFICATE_OR_CRL_FOUND` deta hai. Wo CLI tak internal error banke pahunchta tha ("this is a bug
    in traceract"), jabki galat file user ne di hai -- isliye yahan saaf ValueError bana dete hain.
    """
    if not cafile:
        # System trust store load karna mehnga hai aur har layer/run mein wahi default chahiye.
        global _DEFAULT_VERIFY_CONTEXT
        if _DEFAULT_VERIFY_CONTEXT is None:
            _DEFAULT_VERIFY_CONTEXT = ssl.create_default_context()
        return _DEFAULT_VERIFY_CONTEXT
    try:
        return ssl.create_default_context(cafile=cafile)
    except OSError as exc:                 # ssl.SSLError bhi OSError hai; PermissionError bhi
        if isinstance(exc, ssl.SSLError):
            # `str(exc)` mein OpenSSL ka internal file:line aata hai; reason hi user ke liye kaafi hai.
            detail = (getattr(exc, "reason", None) or "not a valid PEM certificate bundle")
            detail = detail.replace("_", " ").lower()
        else:
            detail = getattr(exc, "strerror", None) or str(exc)
        raise CAFileError(f"not a usable PEM CA bundle: {cafile} ({detail})") from None


def check_cafile(path: str) -> None:
    """CLI validation: bundle load ho sakti hai? Nahi to `CAFileError` (argparse exit 2).

    Sirf "file maujood hai" kaafi nahi: khali ya PEM ke bajaye kuch aur file bhi user ki galti hai, aur wo
    baad mein TLS layer ke andar `ssl.SSLError` banke "internal error" dikhati thi (C1).
    """
    load_verify_context(path)


def server_name(host: str, host_is_ip: bool | None = None) -> str:
    """`wrap_socket` ko dene wala `server_hostname` (C4).

    IP literal bhi as-is jaata hai: verifying contexts (`check_hostname=True`) ke saath
    `server_hostname=None` Python mein `ValueError: check_hostname requires server_hostname` deta hai, aur
    IP-SAN verification hoti hi nahi. Address dene se OpenSSL IP SAN se match karta hai.

    SNI phir bhi nahi jaata: OpenSSL IP literal ke liye SNI extension nahi bhejta (RFC 6066), isliye
    `sni_sent=None` sach hai. Scoped IPv6 (`fe80::1%eth0`) se zone hata dete hain -- zone local routing
    detail hai, certificate ki identity nahi.
    """
    if host_is_ip is None:
        host_is_ip = tcp_layer.is_ip_literal(host)
    return host.split("%", 1)[0] if host_is_ip else host


def _public_bundle() -> str | None:
    """Mozilla CA bundle ka path, agar available ho (C1).

    Stdlib ke paas apna portable bundle nahi hota. `certifi` optional hai: installed ho to public bundle se
    doosri koshish hoti hai, warna fallback skip hota hai aur verdict imaandari se bolta hai ki local trust
    store chain nahi bana paya. Yeh koi naya dependency nahi hai (pyproject/requirements unchanged).
    """
    try:
        import certifi
    except ImportError:
        return None
    path = certifi.where()
    return path if os.path.isfile(path) else None


def _unverified_chain(tls: ssl.SSLSocket) -> tuple[list[dict] | None, bool]:
    """Server ki bheji chain: (chain, api_available).

    Python 3.13+ `get_unverified_chain()` deta hai; 3.12 pe API hi nahi hai. `api_available=False` ka matlab
    "chain nahi mili" nahi, "yeh Python chain dikha hi nahi sakta" hai -- output yahi farq batata hai.
    """
    getter = getattr(tls, "get_unverified_chain", None)
    if getter is None:
        return None, False
    try:
        certs = getter()
    except Exception:
        return None, True
    chain = []
    for cert in certs or []:
        try:
            raw = cert.public_bytes()
            try:
                parsed = x509.load_der_x509_certificate(raw)
            except ValueError:              # version ke hisaab se PEM aa sakta hai
                parsed = x509.load_pem_x509_certificate(raw)
            chain.append({"subject_cn": _name_attr(parsed.subject, NameOID.COMMON_NAME),
                          "issuer_cn": _name_attr(parsed.issuer, NameOID.COMMON_NAME),
                          "not_after": parsed.not_valid_after_utc.isoformat()})
        except Exception:          # ek cert parse na ho to baaki chain na chhodo
            continue
    return (chain or None), True


def _verifies_with(ip: str, target: Target, cafile: str, deadline: float) -> bool | None:
    """Alag CA bundle se verify (C1). True/False, ya None jab budget khatam (matlab pata nahi chala)."""
    if deadline - time.perf_counter() <= 0:
        return None
    try:
        ctx = load_verify_context(cafile)
        tls, _ = _handshake(ip, target.port, target.host, target.host_is_ip, ctx, deadline)
        tls.close()
        return True
    except Exception:
        return False


def _handshake(ip: str, port: int, host: str, host_is_ip: bool, ctx: ssl.SSLContext, deadline: float):
    """TCP connect + TLS handshake. (ssl_socket, handshake_ms) ya exception.

    `deadline` absolute `perf_counter` value hai. Connect aur handshake do alag blocking operations
    hain: dono ko poora timeout dena layer budget ko ~2x tod deta tha. Isliye dono se pehle budget
    dobara napa jaata hai.
    """
    family, address = tcp_layer.socket_address(ip)
    raw = socket.socket(family, socket.SOCK_STREAM)
    try:
        _set_budget(raw, deadline)
        raw.connect((address, port))
        _set_budget(raw, deadline)          # connect ke baad: handshake ko sirf bacha hua time
        # C4: IP literal pe bhi asli address `server_hostname` jaata hai -- warna check_hostname=True
        # contexts ValueError dete hain aur IP-SAN verification hoti hi nahi. OpenSSL IP literal ke liye
        # SNI extension bhejta hi nahi (RFC 6066), isliye `sni_sent=None` phir bhi sach hai.
        tls = ctx.wrap_socket(raw, server_hostname=server_name(host, host_is_ip),
                              do_handshake_on_connect=False)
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

    # C1 + C4: verifying context pehle banao. Galat --cafile file network se pehle hi saaf fail ho jaati hai
    # (warna raw SSLError CLI tak "internal error" banke pahunchta tha).
    try:
        strict = load_verify_context(cafile)
    except CAFileError as exc:
        return LayerResult(layer=LAYER, ok=False, data={"ip": ip},
                           error=f"BAD_CAFILE: {exc}", error_kind="BAD_CAFILE")

    # ---- Pass 1: verify OFF -> cert aur connection details nikalo ----
    # Verify-off pass ko CA store ki zaroorat hi nahi; create_default_context() default certs load karta hai.
    loose = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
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
        chain, chain_api = _unverified_chain(tls)
        data = {
            "ip": ip,
            "handshake_ms": hs_ms,
            "tls_version": tls.version(),
            "cipher": {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]},
            "alpn": tls.selected_alpn_protocol(),
            "sni_sent": None if target.host_is_ip else target.host,
            "cert": parse_cert(der, target.host) if der else None,
            "chain": chain,
            "chain_api": chain_api,
        }
    finally:
        tls.close()

    # ---- Pass 2: verify ON -> OpenSSL ka verdict ----
    # Pass 2 ek NAYA connection hai. Network flaky ho toh wo atak sakta hai, aur wo "cert kharab hai"
    # nahi, "verdict nahi mil paya" hai. Isliye non-cert errors pe ek baar retry, phir bhi na bane toh
    # VERIFY_INCONCLUSIVE (cert ka data bacha rehta hai, par koi jhootha cert-verdict nahi).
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
            # C1: codes 20/21 kabhi kabhi is machine ke trust store ki galti hoti hai, cert ki nahi.
            # User ka --cafile pehle hi use ho chuka hai; warna public bundle se ek extra koshish.
            if kind == "UNTRUSTED_ISSUER" and not cafile and exc.verify_code in (20, 21):
                bundle = _public_bundle()
                if bundle:
                    alt = _verifies_with(ip, target, bundle, deadline)
                    if alt is not None:
                        data["public_bundle_ok"] = alt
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
