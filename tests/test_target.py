import unittest

from traceract.target import TargetError, parse_target


class ParseTargetTests(unittest.TestCase):
    def test_plain_https(self):
        t = parse_target("https://example.com")
        self.assertEqual((t.scheme, t.host, t.port, t.path), ("https", "example.com", 443, "/"))

    def test_no_scheme_assumes_https(self):
        t = parse_target("example.com")
        self.assertEqual((t.scheme, t.port), ("https", 443))

    def test_no_scheme_with_port_and_path(self):
        # urlsplit("example.com:8443/path") ko seedha doge to galat parse hota hai
        t = parse_target("example.com:8443/path")
        self.assertEqual((t.scheme, t.host, t.port, t.path), ("https", "example.com", 8443, "/path"))

    def test_http_port_path_query(self):
        t = parse_target("http://example.com:8080/a?b=1")
        self.assertEqual((t.scheme, t.port, t.path, t.query), ("http", 8080, "/a", "b=1"))

    def test_http_default_port(self):
        self.assertEqual(parse_target("http://example.com").port, 80)

    def test_ipv6_literal(self):
        t = parse_target("https://[::1]:8443/")
        self.assertEqual((t.host, t.port, t.host_is_ip), ("::1", 8443, True))
        self.assertEqual(t.url, "https://[::1]:8443/")

    def test_ipv4_literal(self):
        self.assertTrue(parse_target("http://127.0.0.1:3000").host_is_ip)

    def test_unicode_host_becomes_punycode(self):
        t = parse_target("https://bücher.de")
        self.assertEqual(t.host, "xn--bcher-kva.de")
        self.assertEqual(t.unicode_host, "bücher.de")

    def test_host_is_lowercased(self):
        self.assertEqual(parse_target("https://ExAmPlE.COM").host, "example.com")

    def test_bad_inputs_raise_clean_error_not_traceback(self):
        for bad in ["", "   ", "http://", "https://example.com:99999", "https://example.com:abc",
                    "ftp://example.com", "https://[::1", "https://a..b", "https://example.com:0"]:
            with self.subTest(bad=bad):
                with self.assertRaises(TargetError):
                    parse_target(bad)


class TrailingDotTests(unittest.TestCase):
    """B2: "www.python.org." DNS root label hai, wahi naam hai -- browser bhi normalize karta hai.

    Pehle ye host SNI/Host header mein trailing dot ke saath jaata tha, aur OpenSSL use alag naam
    maan kar jhoota HOSTNAME_MISMATCH deta tha. `original` user ka typed input hi rehna chahiye.
    """

    def test_https_trailing_dot_is_normalized(self):
        t = parse_target("https://www.python.org.")
        self.assertEqual((t.host, t.port), ("www.python.org", 443))
        self.assertEqual(t.original, "https://www.python.org.")
        self.assertEqual(t.url, "https://www.python.org:443/")

    def test_trailing_dot_with_port_and_path(self):
        t = parse_target("www.python.org.:8443/a?b=1")
        self.assertEqual((t.host, t.port, t.path, t.query), ("www.python.org", 8443, "/a", "b=1"))

    def test_localhost_trailing_dot(self):
        self.assertEqual(parse_target("http://localhost.:8080/").host, "localhost")

    def test_unicode_host_trailing_dot(self):
        t = parse_target("https://bücher.de.")
        self.assertEqual(t.host, "xn--bcher-kva.de")
        self.assertEqual(t.unicode_host, "bücher.de")

    def test_plain_ip_trailing_dot_becomes_an_ip(self):
        t = parse_target("http://127.0.0.1.:8080/x")
        self.assertEqual((t.host, t.host_is_ip, t.url), ("127.0.0.1", True, "http://127.0.0.1:8080/x"))

    def test_ipv6_is_unaffected(self):
        t = parse_target("https://[::1]:8443/")
        self.assertEqual((t.host, t.host_is_ip), ("::1", True))

    def test_a_bare_or_double_dot_is_still_a_clean_error(self):
        for bad in ("https://.", "https://..", "https://a..", "https://a.b.."):
            with self.subTest(bad=bad):
                with self.assertRaises(TargetError):
                    parse_target(bad)


if __name__ == "__main__":
    unittest.main()
