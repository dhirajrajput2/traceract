"""TLS layer ke tests: localhost pe asli TLS servers, internet ki zaroorat nahi.

Certs yahin cryptography se banate hain (openssl CLI Windows pe nahi hota):
  CA -> leaf (valid) / leaf (expired) / leaf (wrong host) / self-signed.
"""
import datetime
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from traceract.layers import tls_layer
from traceract.models import LayerResult
from traceract.target import parse_target

NOW = datetime.datetime.now(datetime.timezone.utc)


def make_cert(cn, sans, issuer_cert=None, issuer_key=None, days=(-1, 30), is_ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = issuer_cert.subject if issuer_cert else name
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW + datetime.timedelta(days=days[0]))
         .not_valid_after(NOW + datetime.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = b.sign(issuer_key or key, hashes.SHA256())
    return cert, key


def write_pair(tmp, tag, cert, key):
    cp, kp = os.path.join(tmp, f"{tag}.crt"), os.path.join(tmp, f"{tag}.key")
    with open(cp, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cp, kp


class TlsServer:
    def __init__(self, certfile, keyfile):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.ctx, self.stop = ctx, False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                self.ctx.wrap_socket(c, server_side=True).close()
            except Exception:
                c.close()

    def close(self):
        self.stop = True
        self.sock.close()


def prior_for(ip="127.0.0.1"):
    return [LayerResult(layer="tcp", ok=True, data={"connected_ip": ip})]


class TlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = cls.tmp.name
        cls.ca, ca_key = make_cert("Test CA", None, is_ca=True, days=(-1, 365))
        cls.cafile, _ = write_pair(t, "ca", cls.ca, ca_key)
        cls.good = write_pair(t, "good", *make_cert("localhost", ["localhost", "*.wild.test"], cls.ca, ca_key))
        cls.expired = write_pair(t, "exp", *make_cert("localhost", ["localhost"], cls.ca, ca_key, days=(-30, -1)))
        cls.wrong = write_pair(t, "wrong", *make_cert("other.example", ["other.example"], cls.ca, ca_key))
        cls.selfsigned = write_pair(t, "self", *make_cert("localhost", ["localhost"]))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def scan(self, pair, cafile=None, url=None):
        srv = TlsServer(*pair)
        try:
            t = parse_target(url or f"https://localhost:{srv.port}")
            if url:
                t = parse_target(f"https://localhost:{srv.port}")
            return tls_layer.run(t, 5, prior=prior_for(), cafile=cafile)
        finally:
            srv.close()

    def test_valid_cert(self):
        r = self.scan(self.good, cafile=self.cafile)
        self.assertTrue(r.ok, r.error)
        self.assertTrue(r.data["verified"])
        self.assertTrue(r.data["cert"]["san_matches_host"])
        self.assertTrue(r.data["tls_version"].startswith("TLS"))
        self.assertGreater(r.data["cert"]["days_left"], 20)
        self.assertEqual(r.data["cert"]["issuer_cn"], "Test CA")

    def test_expired(self):
        r = self.scan(self.expired, cafile=self.cafile)
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "CERT_EXPIRED")
        self.assertLess(r.data["cert"]["days_left"], 0)   # verify fail hua, par cert data bacha hai

    def test_hostname_mismatch(self):
        r = self.scan(self.wrong, cafile=self.cafile)
        self.assertEqual(r.error_kind, "HOSTNAME_MISMATCH")
        self.assertFalse(r.data["cert"]["san_matches_host"])
        self.assertEqual(r.data["cert"]["san_dns"], ["other.example"])

    def test_self_signed(self):
        r = self.scan(self.selfsigned, cafile=self.cafile)
        self.assertEqual(r.error_kind, "SELF_SIGNED")
        self.assertTrue(r.data["cert"]["self_issued"])

    def test_untrusted_when_ca_unknown(self):
        # cafile nahi diya -> system store mein Test CA nahi hai -> untrusted
        r = self.scan(self.good)
        self.assertFalse(r.ok)
        self.assertIn(r.error_kind, ("UNTRUSTED_ISSUER", "SELF_SIGNED_IN_CHAIN"))

    def test_plain_tcp_port_is_handshake_failure(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
        threading.Thread(target=lambda: (s.accept()[0].close()), daemon=True).start()
        t = parse_target(f"https://localhost:{s.getsockname()[1]}")
        r = tls_layer.run(t, 3, prior=prior_for())
        s.close()
        self.assertFalse(r.ok)
        self.assertIn(r.error_kind, ("HANDSHAKE_FAILED", "RESET"))

    def test_flaky_verification_handshake_is_inconclusive_not_a_cert_verdict(self):
        # Pass 1 chalne do, Pass 2 (har retry) mein server chup rahe: ye cert-verdict nahi hona chahiye.
        calls = {"n": 0}
        real = tls_layer._handshake

        def flaky(ip, port, host, host_is_ip, ctx, timeout):
            calls["n"] += 1
            if calls["n"] == 1:
                return real(ip, port, host, host_is_ip, ctx, timeout)
            raise socket.timeout()

        srv = TlsServer(*self.selfsigned)
        tls_layer._handshake = flaky
        try:
            r = tls_layer.run(parse_target(f"https://localhost:{srv.port}"), 5, prior=prior_for(),
                              cafile=self.cafile)
        finally:
            tls_layer._handshake = real
            srv.close()
        self.assertEqual(r.error_kind, "VERIFY_INCONCLUSIVE")
        self.assertIsNone(r.data["verified"])
        self.assertTrue(r.data["cert"]["self_issued"])     # cert ka data bacha hai
        self.assertEqual(calls["n"], 3)                     # pass 1 + 2 koshishein

    def test_http_scheme_skips(self):
        r = tls_layer.run(parse_target("http://example.com"), 3, prior=prior_for())
        self.assertTrue(r.ok); self.assertTrue(r.data["skipped"])

    def test_no_tcp_result(self):
        r = tls_layer.run(parse_target("https://example.com"), 3, prior=[])
        self.assertEqual(r.error_kind, "NO_CONNECTION")


class MatchSanTests(unittest.TestCase):
    def test_exact_and_case(self):
        self.assertTrue(tls_layer.match_san("Example.COM", ["example.com"], []))
    def test_wildcard_one_label_only(self):
        self.assertTrue(tls_layer.match_san("a.example.com", ["*.example.com"], []))
        self.assertFalse(tls_layer.match_san("a.b.example.com", ["*.example.com"], []))
        self.assertFalse(tls_layer.match_san("example.com", ["*.example.com"], []))
    def test_ip(self):
        self.assertTrue(tls_layer.match_san("127.0.0.1", [], ["127.0.0.1"]))
        self.assertFalse(tls_layer.match_san("127.0.0.2", [], ["127.0.0.1"]))


if __name__ == "__main__":
    unittest.main()
