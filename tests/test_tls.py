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


def make_cert(cn, sans, issuer_cert=None, issuer_key=None, days=(-1, 30), is_ca=False, ip_sans=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = issuer_cert.subject if issuer_cert else name
    pub = key.public_key()
    issuer_pub = issuer_cert.public_key() if issuer_cert is not None else pub
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NOW + datetime.timedelta(days=days[0]))
         .not_valid_after(NOW + datetime.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub), critical=False))
    if is_ca:
        b = b.add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                            critical=False)
    names = [x509.DNSName(s) for s in (sans or [])]
    names += [x509.IPAddress(ipaddress.ip_address(i)) for i in (ip_sans or [])]
    if names:
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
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
        # C1 ke liye: doosri CA (local store aur Test CA dono se untrusted) -- public bundle ka failure case.
        cls.other_ca, other_key = make_cert("Other CA", None, is_ca=True, days=(-1, 365))
        cls.other_cafile, _ = write_pair(t, "other-ca", cls.other_ca, other_key)
        cls.foreign = write_pair(t, "foreign", *make_cert("localhost", ["localhost"], cls.other_ca, other_key))
        # C4: IP literal target ke liye asli IP-SAN cert. DNS-SAN wala cert sahi verification bhi fail karta hai.
        cls.ip_good = write_pair(t, "ip-good",
                                 *make_cert("127.0.0.1", None, cls.ca, ca_key, ip_sans=["127.0.0.1"]))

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

    def test_ip_literal_sends_no_sni_and_reports_none(self):
        # C4: RFC 6066 IP literal ko SNI mein allow nahi karta. Pehle field jhooth bolta tha ki SNI bheja gaya.
        srv = TlsServer(*self.good)
        try:
            t = parse_target(f"https://127.0.0.1:{srv.port}/")
            r = tls_layer.run(t, 5, prior=prior_for("127.0.0.1"), cafile=self.cafile)
        finally:
            srv.close()
        self.assertIsNone(r.data["sni_sent"])
        self.assertIn(None, srv.sni)                   # server callback ne SNI nahi dekha
        self.assertNotIn("127.0.0.1", srv.sni)
        self.assertIn("cert", r.data)                  # cert data verification fail ke baad bhi bacha
        # C4 regression guard: ye cert sirf "localhost" ke liye hai, isliye asli verdict HOSTNAME_MISMATCH
        # hona chahiye -- pehle `server_hostname=None` ise VERIFY_INCONCLUSIVE ("network problem") bana deta tha.
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "HOSTNAME_MISMATCH")
        self.assertFalse(r.data["verified"])

    def test_ip_literal_verifies_its_ip_san(self):
        # C4 regression: IP target pe `server_hostname=None` ne verifying context ko
        # `ValueError: check_hostname requires server_hostname` diya tha, isliye valid IP-SAN cert bhi
        # VERIFY_INCONCLUSIVE ban jaata tha. Ab address hi server_hostname jaata hai (SNI phir bhi nahi).
        srv = TlsServer(*self.ip_good)
        try:
            r = tls_layer.run(parse_target(f"https://127.0.0.1:{srv.port}/"), 5,
                              prior=prior_for("127.0.0.1"), cafile=self.cafile)
        finally:
            srv.close()
        self.assertTrue(r.ok, r.error)
        self.assertTrue(r.data["verified"])
        self.assertEqual(r.data["cert"]["san_ip"], ["127.0.0.1"])
        self.assertTrue(r.data["cert"]["san_matches_host"])
        self.assertIsNone(r.data["sni_sent"])
        self.assertIn(None, srv.sni)
        self.assertNotIn("127.0.0.1", srv.sni)

    def test_public_bundle_fallback_also_verifies_ip_targets(self):
        # C1+C4: IP target pe public-bundle koshish bhi asli verification honi chahiye (ValueError -> False nahi).
        real = tls_layer._public_bundle
        tls_layer._public_bundle = lambda: self.cafile
        srv = TlsServer(*self.ip_good)
        try:
            r = tls_layer.run(parse_target(f"https://127.0.0.1:{srv.port}/"), 5,
                              prior=prior_for("127.0.0.1"))
        finally:
            tls_layer._public_bundle = real
            srv.close()
        self.assertFalse(r.ok)                     # is machine ke trust store mein Test CA nahi hai
        self.assertEqual(r.error_kind, "UNTRUSTED_ISSUER")
        self.assertTrue(r.data["public_bundle_ok"])

    def test_public_bundle_fallback_separates_chain_from_local_trust_store(self):
        # C1: default store Test CA ko nahi jaanta. Public-bundle retry (yahan patched) usi CA se verify karta hai.
        real = tls_layer._public_bundle
        tls_layer._public_bundle = lambda: self.cafile
        srv = TlsServer(*self.good)
        try:
            r = tls_layer.run(parse_target(f"https://localhost:{srv.port}"), 5, prior=prior_for())
        finally:
            tls_layer._public_bundle = real
            srv.close()
        self.assertFalse(r.ok)                 # is client ke liye verify fail hi hua
        self.assertFalse(r.data["verified"])
        self.assertTrue(r.data["public_bundle_ok"])
        self.assertEqual(r.error_kind, "UNTRUSTED_ISSUER")

    def test_public_bundle_failure_is_recorded_not_assumed(self):
        # C1: doosri CA se signed chain public bundle (Test CA) se bhi verify nahi hoti -> False, koi jhooth nahi.
        real = tls_layer._public_bundle
        tls_layer._public_bundle = lambda: self.cafile
        srv = TlsServer(*self.foreign)
        try:
            r = tls_layer.run(parse_target(f"https://localhost:{srv.port}"), 5, prior=prior_for())
        finally:
            tls_layer._public_bundle = real
            srv.close()
        self.assertFalse(r.ok)
        self.assertFalse(r.data["public_bundle_ok"])

    def test_no_public_bundle_means_no_fallback_attempt(self):
        real = tls_layer._public_bundle
        tls_layer._public_bundle = lambda: None
        srv = TlsServer(*self.good)
        try:
            r = tls_layer.run(parse_target(f"https://localhost:{srv.port}"), 5, prior=prior_for())
        finally:
            tls_layer._public_bundle = real
            srv.close()
        self.assertNotIn("public_bundle_ok", r.data)

    def test_cafile_makes_the_chain_verify_and_skips_the_fallback(self):
        real = tls_layer._public_bundle
        calls = []
        tls_layer._public_bundle = lambda: calls.append(1) or None
        srv = TlsServer(*self.good)
        try:
            r = tls_layer.run(parse_target(f"https://localhost:{srv.port}"), 5, prior=prior_for(),
                              cafile=self.cafile)
        finally:
            tls_layer._public_bundle = real
            srv.close()
        self.assertTrue(r.ok, r.error)
        self.assertEqual(calls, [])            # cafile diya tha, fallback ki zaroorat nahi

    def test_chain_availability_is_reported_honestly(self):
        # C1: 3.12 pe chain API hi nahi; assert "chain]" nahi ho sakta, sirf "available nahi".
        r = self.scan(self.good, cafile=self.cafile)
        self.assertEqual(r.data["chain_api"], hasattr(ssl.SSLSocket, "get_unverified_chain"))
        if not r.data["chain_api"]:
            self.assertIsNone(r.data["chain"])

    def test_unusable_cafile_is_a_clean_layer_error_not_a_crash(self):
        # C1: khali/galat PEM pe raw `ssl.SSLError` bahar aata tha aur CLI "this is a bug" bolta tha.
        for name, content in (("empty", ""),
                              ("text", "this is not a certificate\n"),
                              ("bad-pem", "-----BEGIN CERTIFICATE-----\nnot base64\n"
                                          "-----END CERTIFICATE-----\n")):
            with self.subTest(cafile=name), tempfile.TemporaryDirectory() as tmp:
                bad = os.path.join(tmp, f"{name}.pem")
                with open(bad, "w", encoding="utf-8") as f:
                    f.write(content)
                r = tls_layer.run(parse_target("https://example.com"), 3, prior=prior_for(), cafile=bad)
                self.assertFalse(r.ok)
                self.assertEqual(r.error_kind, "BAD_CAFILE")
                self.assertIn(bad, r.error)
                self.assertNotIn("internal error", r.error.lower())

    def test_check_cafile_accepts_a_real_bundle_and_rejects_a_bad_one(self):
        # C1: CLI validation -- valid bundle chup, galat bundle CAFileError (argparse exit 2).
        tls_layer.check_cafile(self.cafile)
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.pem")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("nope\n")
            with self.assertRaises(tls_layer.CAFileError):
                tls_layer.check_cafile(bad)

    def test_unreadable_cafile_is_a_clean_error(self):
        # C1: file maujood par padhi na ja sake (permissions) -- raw OSError nahi, saaf CAFileError.
        with mock.patch.object(tls_layer.ssl, "create_default_context",
                               side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaises(tls_layer.CAFileError) as caught:
                tls_layer.check_cafile(self.cafile)
        self.assertIn("Permission denied", str(caught.exception))
        self.assertIn(self.cafile, str(caught.exception))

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
        self.assertLessEqual(abs(r.duration_ms - wall), 250)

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


class ChainRenderingTests(unittest.TestCase):
    """C1: chain aur public-bundle result rendering -- 3.12 pe "not available" saaf likha ho."""

    def result(self, **data):
        base = {"tls_version": "TLSv1.3", "cipher": {"name": "TLS_AES_128_GCM_SHA256", "bits": 128},
                "handshake_ms": 12.0, "ip": "1.2.3.4", "sni_sent": "a.com", "cert": None,
                "chain": None, "chain_api": True}
        base.update(data)
        return LayerResult(layer="tls", ok=True, data=base)

    def test_chain_is_shown_when_the_python_api_has_it(self):
        from traceract import render
        lines = render._tls_lines(self.result(chain=[{"subject_cn": "leaf"}, {"subject_cn": "intermediate"}]))
        self.assertTrue(any(l.startswith("chain") and "leaf -> intermediate" in l for l in lines))

    def test_no_chain_api_is_stated_not_hidden(self):
        from traceract import render
        lines = render._tls_lines(self.result(chain=None, chain_api=False))
        self.assertTrue(any("not available" in l and "3.13" in l for l in lines))

    def test_public_bundle_outcome_is_rendered(self):
        from traceract import render
        self.assertTrue(any("verifies" in l for l in render._tls_lines(self.result(public_bundle_ok=True))))
        self.assertTrue(any("also cannot verify" in l
                            for l in render._tls_lines(self.result(public_bundle_ok=False))))


class ServerNameTests(unittest.TestCase):
    """C4: `wrap_socket` ko dene wala naam. IP bhi as-is jaata hai (verification ke liye), SNI nahi jaata."""

    def test_ipv4_and_ipv6_are_passed_through(self):
        self.assertEqual(tls_layer.server_name("127.0.0.1"), "127.0.0.1")
        self.assertEqual(tls_layer.server_name("::1"), "::1")
        self.assertEqual(tls_layer.server_name("::ffff:127.0.0.1"), "::ffff:127.0.0.1")

    def test_scoped_ipv6_drops_the_zone(self):
        # Zone local routing detail hai; certificate ke IP SAN mein zone nahi hota.
        self.assertEqual(tls_layer.server_name("fe80::1%eth0"), "fe80::1")

    def test_hostname_is_unchanged(self):
        self.assertEqual(tls_layer.server_name("example.com"), "example.com")
        self.assertEqual(tls_layer.server_name("example.com", False), "example.com")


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
