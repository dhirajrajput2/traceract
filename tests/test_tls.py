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
import time
import unittest
from unittest import mock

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
        self.sni = []
        ctx.sni_callback = lambda sslobj, name, c: self.sni.append(name)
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

        def flaky(ip, port, host, host_is_ip, ctx, deadline):
            calls["n"] += 1
            if calls["n"] == 1:
                return real(ip, port, host, host_is_ip, ctx, deadline)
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

    def test_trailing_dot_host_is_verified_with_normalized_sni(self):
        # B2: "localhost." browser mein localhost hai; SNI/Host verification bhi normalized naam se honi chahiye.
        srv = TlsServer(*self.good)
        try:
            t = parse_target(f"https://localhost.:{srv.port}")
            r = tls_layer.run(t, 5, prior=prior_for(), cafile=self.cafile)
        finally:
            srv.close()
        self.assertTrue(r.ok, r.error)
        self.assertTrue(r.data["verified"])
        self.assertEqual(r.data["sni_sent"], "localhost")
        self.assertIn("localhost", srv.sni)
        self.assertNotIn("localhost.", srv.sni)

    def test_duration_covers_both_handshakes(self):
        # B5: pehla handshake fast, doosra (verify) slow -- duration dono ka wall time hona chahiye.
        srv = TlsServer(*self.good)
        real = tls_layer._handshake
        calls = []

        def slow_second(ip, port, host, host_is_ip, ctx, deadline):
            calls.append(deadline)
            if len(calls) == 2:
                time.sleep(0.15)
            return real(ip, port, host, host_is_ip, ctx, deadline)

        tls_layer._handshake = slow_second
        try:
            t0 = time.perf_counter()
            r = tls_layer.run(parse_target(f"https://localhost:{srv.port}"), 5,
                              prior=prior_for(), cafile=self.cafile)
            wall = (time.perf_counter() - t0) * 1000
        finally:
            tls_layer._handshake = real
            srv.close()
        self.assertTrue(r.ok, r.error)
        self.assertEqual(len(calls), 2)
        self.assertGreaterEqual(r.duration_ms, 140, "pass 2 ka time duration mein nahi aaya")
        self.assertLessEqual(abs(r.duration_ms - wall), 80)

    def test_verify_handshake_gets_only_the_remaining_layer_budget(self):
        # Pass 1 budget ka 0.2s kha gaya: pass 2 ko poora timeout nahi, bacha hua time milna chahiye.
        srv = TlsServer(*self.good)
        real = tls_layer._handshake
        calls = []

        def slow_first(ip, port, host, host_is_ip, ctx, deadline):
            calls.append(deadline - time.perf_counter())     # is call ko mila bacha hua budget
            if len(calls) == 1:
                time.sleep(0.2)
            return real(ip, port, host, host_is_ip, ctx, deadline)

        tls_layer._handshake = slow_first
        try:
            r = tls_layer.run(parse_target(f"https://localhost:{srv.port}"), 0.5,
                              prior=prior_for(), cafile=self.cafile)
        finally:
            tls_layer._handshake = real
            srv.close()
        self.assertTrue(r.ok, r.error)
        self.assertGreaterEqual(len(calls), 2)
        self.assertLess(calls[1], 0.4, f"pass 2 ko poora timeout mil gaya: {calls[1]}")
        self.assertGreater(calls[1], 0)

    def test_connect_and_handshake_share_one_deadline(self):
        # F4: connect 0.25s khaata hai, phir server TLS hello ka jawab hi nahi deta. Handshake ko poora
        # 0.5s nahi, bacha hua ~0.25s milna chahiye (pehle connect 0.5 + handshake 0.5 = ~0.75s lagta tha).
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        port = srv.getsockname()[1]
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        real_socket = socket.socket

        class SlowConnect(real_socket):
            def connect(self, addr):
                time.sleep(0.25)
                return super().connect(addr)

        deadline = time.perf_counter() + 0.5
        try:
            with mock.patch.object(tls_layer.socket, "socket", SlowConnect):
                t0 = time.perf_counter()
                with self.assertRaises((socket.timeout, TimeoutError)):
                    tls_layer._handshake("127.0.0.1", port, "localhost", False, ctx, deadline)
                wall = time.perf_counter() - t0
        finally:
            srv.close()
        self.assertGreaterEqual(wall, 0.45)          # ek layer budget ke andar
        self.assertLess(wall, 0.65, f"connect+handshake ne ek budget se zyada liya: {wall:.3f}s")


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
