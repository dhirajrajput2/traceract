"""HTTP layer ke tests: localhost pe asli HTTP/HTTPS servers, internet ki zaroorat nahi."""
import socket
import ssl
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from traceract.layers import http_layer
from traceract.models import LayerResult
from traceract.target import parse_target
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

    def test_refused_port(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        t = parse_target(f"http://127.0.0.1:{port}/")
        r = http_layer.run(t, 5, prior=prior())
        self.assertEqual(r.error_kind, "REFUSED")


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


if __name__ == "__main__":
    unittest.main()
