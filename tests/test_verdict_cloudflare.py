"""Cloudflare-specific verdicts: 520-526 aur redirect loops. Texts Cloudflare ke docs se verify kiye gaye (2026-12-10)."""
import unittest

from tests.test_verdict import dns_ok, http_status, res, tcp_ok, tls_ok, verdict
from traceract.verdict import _CF_52X

CF = [("server", "cloudflare"), ("cf-ray", "8a1f2c3d4e5f6a7b-BOM")]


def cf_loop(kind="REDIRECT_LOOP", headers=CF):
    hops = [{"url": u, "status": 301, "reason": "Moved", "headers": [list(h) for h in headers], "cookies": [],
             "body_snippet": None}
            for u in ("http://a.com/", "https://a.com/", "http://a.com/")]
    return res("http", kind, data={"hops": hops})


def run(*layers):
    return verdict(dns_ok(), tcp_ok(), tls_ok(), *layers)


class Cloudflare52xTests(unittest.TestCase):
    def test_every_52x_code_is_in_the_table(self):
        self.assertEqual(sorted(_CF_52X), [520, 521, 522, 523, 524, 525, 526])

    def test_with_cloudflare_detected(self):
        expect = {520: ("empty or unexpected", "medium"), 521: ("connection refused", "high"),
                  522: ("TCP connection", "high"), 523: ("cannot reach", "high"),
                  524: ("did not answer in time", "high"), 525: ("TLS handshake", "high"),
                  526: ("certificate", "high")}
        for status, (word, conf) in expect.items():
            with self.subTest(status=status):
                v = run(http_status(status, CF))
                self.assertEqual((v.failed_layer, v.code, v.confidence), ("http", f"HTTP_{status}", conf))
                self.assertIn(word, v.headline)
                self.assertNotIn("Server error", v.headline)                   # generic fallback nahi
                self.assertTrue(any("cf-ray" in b for b in v.based_on))         # evidence cite hota hai
                self.assertIn("bypass Cloudflare", " ".join(v.next_checks))
                self.assertIn("Ray ID", " ".join(v.next_checks))

    def test_without_cloudflare_headers_confidence_drops_and_says_why(self):
        for status in (522, 520):
            with self.subTest(status=status):
                v = run(http_status(status))
                self.assertEqual(v.confidence, "medium" if status == 522 else "low")
                self.assertIn("rests on the status code alone", v.why)
                self.assertEqual(v.based_on, [])

    def test_522_names_the_firewall_check_and_524_says_it_is_not_a_network_block(self):
        self.assertIn("IP ranges", " ".join(run(http_status(522, CF)).next_checks))
        self.assertIn("not a network block", run(http_status(524, CF)).why)

    def test_a_52x_page_is_never_mistaken_for_a_waf_block(self):
        body = "<html><title>Attention Required! | Cloudflare</title>Sorry, you have been blocked</html>"
        v = run(http_status(522, CF, body))
        self.assertNotIn("Blocked by", v.headline)
        self.assertIn("522", v.why)

    def test_the_403_and_502_paths_are_untouched(self):
        self.assertIn("403 Forbidden", run(http_status(403, CF)).headline)
        self.assertIn("Bad gateway (502) at cloudflare", run(http_status(502, CF)).headline)


class CloudflareRedirectLoopTests(unittest.TestCase):
    def test_loop_behind_cloudflare_lists_the_documented_causes(self):
        v = run(cf_loop())
        self.assertEqual((v.confidence, v.code), ("high", "REDIRECT_LOOP"))              # loop hona fact hai
        for word in ("Flexible", "Full/Full strict", "Always Use HTTPS"):
            self.assertIn(word, v.why)
        self.assertIn("Flexible + an HTTPS redirect", v.next_checks[0])
        self.assertTrue(v.based_on)

    def test_too_many_redirects_gets_the_same_hint(self):
        v = run(cf_loop("TOO_MANY_REDIRECTS"))
        self.assertIn("Flexible", v.why)

    def test_loop_without_cloudflare_has_no_cloudflare_advice(self):
        v = run(cf_loop(headers=[("server", "nginx")]))
        self.assertNotIn("Cloudflare", v.why)
        self.assertNotIn("Flexible", " ".join(v.next_checks))
        self.assertEqual(v.based_on, [])


if __name__ == "__main__":
    unittest.main()
