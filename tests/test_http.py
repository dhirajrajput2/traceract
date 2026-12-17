"""HTTP layer ke tests: localhost pe asli HTTP/HTTPS servers, internet ki zaroorat nahi."""
import gzip
import json
import os
import socket
import ssl
import threading
import time
import unittest
import zlib
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from traceract.layers import http_layer
from traceract.models import LayerResult
from traceract.target import parse_target
from traceract.verdict import build_verdict
from tests.test_tls import make_cert, write_pair
import tempfile


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except ConnectionError:
            pass  # client timeout karke ja chuka (slow test)

    def do_GET(self):
        p = self.path
        if p == "/":
            self._send(200, b"<html>hello</html>", [("Content-Type", "text/html"), ("Server", "testsrv"),
                                                    ("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=Lax"),
                                                    ("Set-Cookie", "b=2")])
        elif p == "/r1":
            self._send(301, headers=[("Location", "/r2")])
        elif p == "/r2":
            self._send(302, headers=[("Location", "/")])
        elif p == "/loop-a":
            self._send(302, headers=[("Location", "/loop-b")])
        elif p == "/loop-b":
            self._send(302, headers=[("Location", "/loop-a")])
        elif p == "/403":
            self._send(403, b"<h1>Attention Required! | Blocked</h1>", [("Content-Type", "text/html")])
        elif p == "/502":
            self._send(502, b"bad gateway", [("Content-Type", "text/plain")])
        elif p == "/slow":
            time.sleep(3)
            self._send(200, b"late")
        elif p == "/empty":
            self.close_connection = True      # bina jawab ke connection band
            self.connection.close()
        elif p == "/binary":
            self._send(200, bytes(range(256)), [("Content-Type", "application/octet-stream")])
        elif p == "/gzip":
            text = b"<html>gzip compressed hello</html>"
            self._send(200, gzip.compress(text), [("Content-Type", "text/html"), ("Content-Encoding", "gzip")])
        elif p == "/deflate":
            text = b"<html>deflate compressed hello</html>"
            self._send(200, zlib.compress(text), [("Content-Type", "text/html"), ("Content-Encoding", "deflate")])
        elif p == "/raw-deflate":
            text = b"<html>raw deflate hello</html>"
            obj = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            self._send(200, obj.compress(text) + obj.flush(),
                       [("Content-Type", "text/html"), ("Content-Encoding", "deflate")])
        elif p == "/big-gzip":
            self._send(200, gzip.compress(b"A" * 200_000),
                       [("Content-Type", "text/html"), ("Content-Encoding", "gzip")])
        elif p == "/brotli-body":
            self._send(200, b"pretend-brotli", [("Content-Type", "text/html"), ("Content-Encoding", "br")])
        elif p == "/stacked-encoding":
            self._send(200, gzip.compress(b"<html>stacked</html>"),
                       [("Content-Type", "text/html"), ("Content-Encoding", "gzip, br")])
        elif p == "/weird-cookie":
            self._send(200, b"ok", [("Set-Cookie", 'sess="abc; session=SECRET"; Secure; HttpOnly')])
        elif p == "/weird-cookie-unquoted":
            self._send(200, b"ok", [("Set-Cookie", "tok=abc; session=SECRET; Path=/")])
        elif p == "/set-cookie2":
            self._send(200, b"ok", [("Set-Cookie2", "sess2=SECRETTOKEN2; Version=1; Secure")])
        elif p == "/weird-cookie-duplicate":
            self._send(200, b"ok", [("Set-Cookie", "a=one; session=SECRET_A; Secure"),
                                    ("Set-Cookie", 'b="two; session=SECRET_B"; HttpOnly')])
        elif p == "/r-badport":
            self._send(302, headers=[("Location", "http://example.com:99999/x")])
        elif p == "/r-badipv6":
            self._send(302, headers=[("Location", "http://[::1")])
        elif p == "/r-noloc":
            self._send(301)
        elif p == "/r-empty-loc":
            self._send(302, headers=[("Location", "")])
        elif p == "/r-ftp":
            self._send(302, headers=[("Location", "ftp://example.com/file")])
        elif p == "/r-nohost":
            self._send(302, headers=[("Location", "http://:80/path")])
        elif p == "/r-javascript":
            self._send(302, headers=[("Location", "javascript:alert(1)")])
        elif p == "/r-port0":
            self._send(302, headers=[("Location", "http://127.0.0.1:0/x")])
        elif p == "/r-port00":
            self._send(302, headers=[("Location", "http://127.0.0.1:00/x")])
        elif p == "/r-300":
            self._send(300)
        elif p == "/r-304":
            self._send(304)
        elif p == "/r-slow":
            self._send(302, headers=[("Location", "/slow")])
        elif p.startswith("/chain/"):
            n = int(p.rsplit("/", 1)[1])
            if n >= 20:
                self._send(200, b"done")
            else:
                time.sleep(0.1)
                self._send(302, headers=[("Location", f"/chain/{n + 1}")])
        elif p == "/echo-host":
            self._send(200, self.headers.get("Host", "").encode(), [("Content-Type", "text/plain")])
        else:
            self._send(404, b"nope", [("Content-Type", "text/plain")])


def start(server_ctx=None):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    if server_ctx:
        srv.socket = server_ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def prior():
    return [LayerResult(layer="tcp", ok=True, data={"connected_ip": "127.0.0.1"})]


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def go(self, path, timeout=5, **kw):
        t = parse_target(f"http://127.0.0.1:{self.port}{path}")
        return http_layer.run(t, timeout, prior=prior(), **kw)

    def test_ok_headers_and_cookies(self):
        r = self.go("/")
        self.assertTrue(r.ok)
        h = r.data["hops"][0]
        self.assertEqual(h["status"], 200)
        self.assertIn(["Server", "testsrv"], h["headers"])
        self.assertEqual([c["name"] for c in h["cookies"]], ["a", "b"])        # duplicate Set-Cookie bache
        self.assertEqual(h["cookies"][0]["flags"], ["secure", "httponly"])
        self.assertEqual(h["cookies"][0]["samesite"], "Lax")
        # cookie ki VALUE report mein nahi jaati (session token leak na ho)
        self.assertNotIn("a=1", h["cookies"][0]["raw"])
        self.assertIn("hidden", h["cookies"][0]["raw"])
        self.assertIn("Secure", h["cookies"][0]["raw"])
        self.assertIn("hello", h["body_snippet"])

    def test_cookie_values_are_not_kept_anywhere_in_the_hop(self):
        # Set-Cookie ki value na cookies[] mein, na headers[] mein (report share hoti hai)
        h = self.go("/").data["hops"][0]
        flat = repr(h)
        self.assertNotIn("a=1", flat)
        self.assertNotIn("b=2", flat)
        set_cookie_headers = [v for k, v in h["headers"] if k.lower() == "set-cookie"]
        self.assertEqual(len(set_cookie_headers), 2)                 # dono headers abhi bhi list mein hain
        self.assertTrue(all("hidden" in v for v in set_cookie_headers))
        self.assertTrue(all("_orig" not in c for c in h["cookies"]))   # internal key bahar nahi jaati

    def test_redirect_chain_is_followed_manually(self):
        r = self.go("/r1")
        self.assertTrue(r.ok)
        self.assertEqual([h["status"] for h in r.data["hops"]], [301, 302, 200])
        self.assertEqual(r.data["redirect_count"], 2)
        self.assertTrue(r.data["final_url"].endswith("/"))

    def test_redirect_loop(self):
        r = self.go("/loop-a")
        self.assertEqual(r.error_kind, "REDIRECT_LOOP")

    def test_too_many_redirects(self):
        r = self.go("/r1", max_redirects=1)
        self.assertEqual(r.error_kind, "TOO_MANY_REDIRECTS")

    def test_403_keeps_block_page_body(self):
        r = self.go("/403")
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "HTTP_403")
        self.assertIn("Attention Required", r.data["hops"][0]["body_snippet"])

    def test_502(self):
        r = self.go("/502")
        self.assertEqual(r.error_kind, "HTTP_502")
        self.assertIn("502", r.error)
        self.assertNotIn("proxy", r.error)      # layer sirf fact batati hai, interpretation verdict.py ka kaam hai

    def test_404_is_a_failure_with_status(self):
        self.assertEqual(self.go("/missing").error_kind, "HTTP_404")

    def test_slow_server_times_out(self):
        t0 = time.perf_counter()
        r = self.go("/slow", timeout=1)
        self.assertEqual(r.error_kind, "TIMEOUT")
        self.assertLess(time.perf_counter() - t0, 2.5)

    def test_connection_closed_without_reply(self):
        r = self.go("/empty")
        self.assertIn(r.error_kind, ("EMPTY_RESPONSE", "RESET"))

    def test_binary_body_has_no_snippet(self):
        self.assertIsNone(self.go("/binary").data["hops"][0]["body_snippet"])

    def test_gzip_and_deflate_bodies_are_decoded_not_mojibake(self):
        # C10: server Accept-Encoding: identity ignore karke compressed body bhejta hai.
        for path, needle in (("/gzip", "gzip compressed hello"), ("/deflate", "deflate compressed hello"),
                             ("/raw-deflate", "raw deflate hello")):
            with self.subTest(path=path):
                h = self.go(path).data["hops"][0]
                self.assertIn(needle, h["body_snippet"])
                self.assertNotIn("\ufffd", h["body_snippet"])
                self.assertIsNone(h["body_note"])

    def test_compressed_snippet_is_bounded(self):
        h = self.go("/big-gzip").data["hops"][0]
        self.assertLessEqual(len(h["body_snippet"]), http_layer.SNIPPET_BYTES)

    def test_unknown_content_encoding_skips_snippet_with_a_note(self):
        h = self.go("/brotli-body").data["hops"][0]
        self.assertIsNone(h["body_snippet"])
        self.assertIn("br", h["body_note"])
        self.assertIn("snippet skipped", h["body_note"])

    def test_stacked_content_encodings_skip_the_snippet_with_a_note(self):
        # C10 follow-up: "gzip, br" ko sirf gzip maan ke kholna aadhi decoded mojibake deta tha.
        h = self.go("/stacked-encoding").data["hops"][0]
        self.assertIsNone(h["body_snippet"])
        self.assertIn("stacked content-encodings", h["body_note"])
        self.assertIn("gzip, br", h["body_note"])

    def test_refused_port(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        t = parse_target(f"http://127.0.0.1:{port}/")
        r = http_layer.run(t, 5, prior=prior())
        self.assertEqual(r.error_kind, "REFUSED")

    def test_trailing_dot_target_sends_a_normalized_host_header(self):
        # B2: Host header mein trailing dot nahi jaana chahiye (browser bhi normalize karta hai).
        t = parse_target(f"http://127.0.0.1.:{self.port}/echo-host")
        r = http_layer.run(t, 5, prior=prior())
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.data["hops"][0]["body_snippet"], f"127.0.0.1:{self.port}")

    def test_duration_includes_a_failed_redirect_hop(self):
        # B5: 302 ke baad target timeout hua -- duration mein us failed hop ka wall time bhi aaye.
        t0 = time.perf_counter()
        r = self.go("/r-slow", timeout=1)
        wall = (time.perf_counter() - t0) * 1000
        self.assertEqual(r.error_kind, "TIMEOUT")
        self.assertGreaterEqual(r.duration_ms, 900, "failed hop ka time duration se bahar reh gaya")
        self.assertLessEqual(abs(r.duration_ms - wall), 250)
        self.assertIn("total_ms", r.data["hops"][-1])
        self.assertGreaterEqual(r.data["hops"][-1]["total_ms"], 800)

    def test_redirect_chain_is_bounded_by_the_layer_budget(self):
        # 20 slow hops, budget 0.35s: poori chain nahi, budget pe rukna chahiye.
        t0 = time.perf_counter()
        r = self.go("/chain/0", timeout=0.35)
        wall = (time.perf_counter() - t0) * 1000
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "TIMEOUT")
        self.assertLess(r.data["redirect_count"], 20)
        self.assertLess(wall, 800, f"redirect chain ne layer budget cross kiya: {wall:.0f} ms")
        self.assertGreaterEqual(r.duration_ms, 300)
        self.assertLessEqual(abs(r.duration_ms - wall), 250)

    def test_connect_and_request_share_one_deadline(self):
        # F4: connect 0.25s khaata hai, phir /slow server 3s tak jawab nahi deta. Request ko poora
        # 0.5s nahi, bacha hua ~0.25s milna chahiye (pehle connect 0.5 + request 0.5 = ~1s lagta tha).
        real_socket = socket.socket

        class SlowConnect(real_socket):
            def connect(self, addr):
                time.sleep(0.25)
                return super().connect(addr)

        with mock.patch.object(http_layer.socket, "socket", SlowConnect):
            t0 = time.perf_counter()
            r = self.go("/slow", timeout=0.5)
            wall = (time.perf_counter() - t0) * 1000
        self.assertEqual(r.error_kind, "TIMEOUT")
        self.assertLess(wall, 620, f"connect+request ne ek budget se zyada liya: {wall:.0f} ms")


class BadRedirectTests(unittest.TestCase):
    """B1/C2: server ka `Location` kisi bhi tarah ka ho -- traceback nahi, saaf BAD_REDIRECT verdict.

    Remote server (ya beech ka proxy) header bhejta hai, isliye ye ek remote crash vector tha. Ab har
    follow-na-ho-sakne wala redirect ek normal layer failure hai, aur "ALL GOOD" kabhi nahi.
    """

    @classmethod
    def setUpClass(cls):
        cls.srv = start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def go(self, path):
        t = parse_target(f"http://127.0.0.1:{self.port}{path}")
        return http_layer.run(t, 5, prior=prior())

    def assert_bad_redirect(self, r, *needles):
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "BAD_REDIRECT")
        self.assertIn("BAD_REDIRECT", r.error)
        for needle in needles:
            self.assertIn(needle, r.error)
        failed = r.data["hops"][-1]
        self.assertEqual(failed["error"], "BAD_REDIRECT")
        self.assertTrue(failed.get("message"))
        return failed

    def test_out_of_range_port(self):
        failed = self.assert_bad_redirect(self.go("/r-badport"), "example.com:99999", "99999")
        self.assertEqual(failed["url"], "http://example.com:99999/x")

    def test_malformed_ipv6_url(self):
        failed = self.assert_bad_redirect(self.go("/r-badipv6"), "[::1")
        self.assertEqual(failed["url"], "http://[::1")

    def test_missing_location_is_not_all_good(self):
        failed = self.assert_bad_redirect(self.go("/r-noloc"), "301", "Location")
        self.assertEqual(failed["url"], f"http://127.0.0.1:{self.port}/r-noloc")

    def test_empty_location_is_not_all_good(self):
        self.assert_bad_redirect(self.go("/r-empty-loc"), "302", "Location")

    def test_unsupported_scheme(self):
        failed = self.assert_bad_redirect(self.go("/r-ftp"), "ftp://example.com/file", "scheme")
        self.assertEqual(failed["url"], "ftp://example.com/file")

    def test_javascript_scheme(self):
        self.assert_bad_redirect(self.go("/r-javascript"), "javascript")

    def test_location_without_host(self):
        self.assert_bad_redirect(self.go("/r-nohost"), "http://:80/path", "host")

    def test_port_zero_is_rejected_not_defaulted(self):
        # F2: 0/00 valid port nahi hain. Pehle `u.port or default` unhe chupchap 80/443 bana deta tha,
        # isliye ek follow-na-ho-sakne wala redirect default port pe "ALL GOOD" ban sakta tha.
        for path, url in (("/r-port0", "http://127.0.0.1:0/x"), ("/r-port00", "http://127.0.0.1:00/x")):
            failed = self.assert_bad_redirect(self.go(path), url, "port")
            self.assertEqual(failed["url"], url)

    def test_parse_hop_url_keeps_none_and_zero_apart(self):
        self.assertEqual(http_layer._parse_hop_url("http://example.com/"), ("http", "example.com", 80, False))
        self.assertEqual(http_layer._parse_hop_url("https://example.com/"), ("https", "example.com", 443, True))
        self.assertEqual(http_layer._parse_hop_url("http://example.com:8080/"),
                         ("http", "example.com", 8080, False))
        for bad in ("http://example.com:0/", "http://example.com:00/", "https://example.com:0/"):
            with self.subTest(bad=bad):
                with self.assertRaises(http_layer._BadRedirect) as caught:
                    http_layer._parse_hop_url(bad)
                self.assertIn("port", str(caught.exception))

    def test_port_zero_redirect_can_never_produce_all_good(self):
        # F2: layer fail hai hi, par verdict/exit-code path bhi "ALL GOOD" na dikhaye (B1 ka asli maqsad).
        t = parse_target(f"http://127.0.0.1:{self.port}/r-port0")
        r = http_layer.run(t, 5, prior=prior())
        results = [LayerResult(layer="dns", ok=True, data={"addresses": [{"ip": "127.0.0.1"}]}),
                   LayerResult(layer="tcp", ok=True, data={"port": self.port, "attempts": []}),
                   LayerResult(layer="tls", ok=True, data={"skipped": True}), r]
        v = build_verdict(results, [], t)
        self.assertFalse(r.ok)
        self.assertFalse(v.ok)
        self.assertEqual(v.failed_layer, "http")
        self.assertNotIn("ALL GOOD", v.headline.upper())

    def test_other_3xx_is_not_all_good(self):
        # C2: 300/304 ko tool follow nahi karta -- par "ALL GOOD" bhi nahi keh sakta.
        for path, status in (("/r-300", 300), ("/r-304", 304)):
            r = self.go(path)
            self.assertFalse(r.ok, path)
            self.assertEqual(r.error_kind, "UNFOLLOWED_REDIRECT", path)
            self.assertIn(str(status), r.error)
            self.assertEqual(r.data["hops"][-1]["error"], "UNFOLLOWED_REDIRECT")


class CookiePrivacyTests(unittest.TestCase):
    """Set-Cookie value kabhi leak na ho: quoted/malformed values bhi.

    RFC 6265 mein `;` value ke andar allowed nahi hai, par asli servers bhejte hain. Parser ko phir bhi
    poora value redact karna chahiye, warna session token --report JSON / --md mein chala jata hai.
    """

    def test_quoted_semicolon_value_never_leaks(self):
        c = http_layer.parse_set_cookie('sess="abc; session=SECRET"; Secure; HttpOnly')
        self.assertEqual(c["name"], "sess")
        self.assertNotIn("SECRET", c["raw"])
        self.assertEqual(c["flags"], ["secure", "httponly"])
        self.assertIn("Secure", c["raw"])
        self.assertIn("hidden", c["raw"])

    def test_unquoted_extra_pair_is_not_exposed(self):
        c = http_layer.parse_set_cookie("tok=abc; session=SECRET; Path=/")
        self.assertEqual(c["name"], "tok")
        self.assertNotIn("SECRET", c["raw"])
        self.assertIn("Path=/", c["raw"])

    def test_unknown_attributes_are_dropped_from_safe_raw(self):
        c = http_layer.parse_set_cookie("x=1; Priority=High; Partitioned; Secure")
        self.assertNotIn("Priority", c["raw"])
        self.assertNotIn("Partitioned", c["raw"])
        self.assertIn("Secure", c["raw"])

    def test_empty_and_no_equals_values_are_safe(self):
        empty = http_layer.parse_set_cookie("empty=; Path=/")
        self.assertEqual(empty["name"], "empty")
        self.assertEqual(empty["raw"], "empty=<0 chars hidden>; Path=/")
        flag_only = http_layer.parse_set_cookie("justaname")
        self.assertEqual(flag_only["name"], "justaname")
        self.assertNotIn("=", flag_only["raw"])

    def test_quoted_escaped_quote_does_not_end_the_value_early(self):
        c = http_layer.parse_set_cookie(r'tok="a\"; session=SECRET"; Path=/')
        self.assertNotIn("SECRET", c["raw"])
        self.assertIn("Path=/", c["raw"])

    def test_duplicate_headers_are_all_parsed_and_redacted(self):
        srv = start()
        try:
            t = parse_target(f"http://127.0.0.1:{srv.server_address[1]}/weird-cookie-duplicate")
            r = http_layer.run(t, 5, prior=prior())
            h = r.data["hops"][0]
            self.assertEqual([c["name"] for c in h["cookies"]], ["a", "b"])
            flat = repr(h)
            for secret in ("a=one", "b=two", "SECRET_A", "SECRET_B"):
                self.assertNotIn(secret, flat)
            set_cookie_headers = [v for k, v in h["headers"] if k.lower() == "set-cookie"]
            self.assertEqual(len(set_cookie_headers), 2)
            for value in set_cookie_headers:
                self.assertNotIn("SECRET", value)
                self.assertIn("hidden", value)
            self.assertNotIn("SECRET", json.dumps(asdict(r)))
        finally:
            srv.shutdown(); srv.server_close()

    def test_set_cookie2_values_are_redacted_like_set_cookie(self):
        # F1: RFC 2965 ka Set-Cookie2 bhi cookie hai -- value raw headers/JSON report mein nahi jaani chahiye.
        srv = start()
        try:
            t = parse_target(f"http://127.0.0.1:{srv.server_address[1]}/set-cookie2")
            r = http_layer.run(t, 5, prior=prior())
            h = r.data["hops"][0]
            self.assertEqual([c["name"] for c in h["cookies"]], ["sess2"])
            self.assertNotIn("SECRETTOKEN2", repr(h))
            self.assertNotIn("SECRETTOKEN2", json.dumps(asdict(r)))
            values = [v for k, v in h["headers"] if k.lower() == "set-cookie2"]
            self.assertEqual(len(values), 1)                 # header list se gayab nahi hota
            self.assertNotIn("SECRETTOKEN2", values[0])
            self.assertIn("hidden", values[0])
        finally:
            srv.shutdown(); srv.server_close()

    def test_cookie_header_names_are_recognised_case_and_space_insensitively(self):
        for name in ("Set-Cookie", "set-cookie", "SET-COOKIE2", " Set-Cookie2 ", "set-cookie2\t"):
            self.assertTrue(http_layer._is_cookie_header(name), name)
        for name in ("", "Set-Cookie3", "X-Set-Cookie", "Cookie", "set-cookiex"):
            self.assertFalse(http_layer._is_cookie_header(name), name)


class HttpsTests(unittest.TestCase):
    def test_https_with_trusted_local_ca(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca, ca_key = make_cert("Test CA", None, is_ca=True, days=(-1, 365))
            cafile, _ = write_pair(tmp, "ca", ca, ca_key)
            cp, kp = write_pair(tmp, "srv", *make_cert("localhost", ["localhost"], ca, ca_key))
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(cp, kp)
            srv = start(sctx)
            try:
                t = parse_target(f"https://localhost:{srv.server_address[1]}/r1")
                r = http_layer.run(t, 5, prior=prior(), cafile=cafile)
                self.assertTrue(r.ok, r.error)
                self.assertEqual([h["status"] for h in r.data["hops"]], [301, 302, 200])
                self.assertTrue(all(h["url"].startswith("https://") for h in r.data["hops"]))
            finally:
                srv.shutdown(); srv.server_close()

    def test_https_to_an_ip_literal_verifies_its_ip_san(self):
        # C4 regression: IP target pe `server_hostname=None` ne `ValueError: check_hostname requires
        # server_hostname` diya tha -> HTTP layer ERROR + generic verdict, valid cert hone ke baad bhi.
        with tempfile.TemporaryDirectory() as tmp:
            ca, ca_key = make_cert("Test CA", None, is_ca=True, days=(-1, 365))
            cafile, _ = write_pair(tmp, "ca", ca, ca_key)
            cp, kp = write_pair(tmp, "ip", *make_cert("127.0.0.1", None, ca, ca_key,
                                                      ip_sans=["127.0.0.1"]))
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(cp, kp)
            srv = start(sctx)
            try:
                t = parse_target(f"https://127.0.0.1:{srv.server_address[1]}/")
                r = http_layer.run(t, 5, prior=prior(), cafile=cafile)
                self.assertTrue(r.ok, r.error)
                self.assertIsNone(r.error_kind)
                self.assertEqual(r.data["final_status"], 200)
                self.assertNotIn("ValueError", r.error or "")
            finally:
                srv.shutdown(); srv.server_close()

    def test_unusable_cafile_is_a_layer_error_not_a_crash(self):
        # C1: HTTPS target + galat --cafile = saaf BAD_CAFILE (raw SSLError/ValueError nahi).
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad-ca.pem")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("this is not a certificate\n")
            r = http_layer.run(parse_target("https://example.com/"), 3, prior=[], cafile=bad)
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "BAD_CAFILE")
        self.assertIn(bad, r.error)


if __name__ == "__main__":
    unittest.main()
