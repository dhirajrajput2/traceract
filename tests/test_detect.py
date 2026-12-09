"""Detection engine ke tests. Fixtures asli outputs jaisi hain (cloudflare.com ka real run, 2026-12-09)."""
import tempfile
import unittest
from pathlib import Path

from traceract.detect import engine
from traceract.detect.engine import SignatureError, detect, load_signatures, summarize
from traceract.models import LayerResult


def dns(ns=(), cnames=()):
    return LayerResult(layer="dns", ok=True, data={
        "nameservers": list(ns), "cname_chain": [{"name": n, "target": t} for n, t in cnames]})


def http(*hops):
    return LayerResult(layer="http", ok=True, data={"hops": list(hops)})


def hop(headers, cookies=(), body=None, status=200):
    return {"url": "x", "status": status, "headers": [list(h) for h in headers],
            "cookies": [{"name": n, "flags": [], "samesite": None, "raw": f"{n}=v; Secure"} for n in cookies],
            "body_snippet": body}


# cloudflare.com ka asli run (tere paste kiye output se; sirf wo headers jo render ne dikhaye the)
CLOUDFLARE = [
    dns(ns=["ns3.cloudflare.com", "ns4.cloudflare.com", "ns5.cloudflare.com"]),
    http(
        hop([("content-type", "text/html"), ("location", "https://www.cloudflare.com/"), ("server", "cloudflare"),
             ("cf-ray", "a671ab82ed4a88ea-BOM")], cookies=["__cf_bm"], status=301),
        hop([("server", "cloudflare"), ("cf-ray", "a671ab83987ad8f9-BOM"), ("cf-cache-status", "HIT"),
             ("x-served-by", "marketing-site")], cookies=["_ga", "__cf_bm"]),
    ),
]


def by_signal(evidence, text):
    return [e for e in evidence if text in e.signal]


class DetectTests(unittest.TestCase):
    def test_cloudflare_real_output(self):
        ev = detect(CLOUDFLARE)
        s = summarize(ev)
        self.assertEqual([x["component"] for x in s], ["cloudflare"])
        self.assertEqual(s[0]["confidence"], "high")
        ray = by_signal(ev, "cf-ray")[0]
        self.assertEqual((ray.confidence, ray.layer), ("high", "http"))
        self.assertIn("hops 1,2", ray.signal)
        self.assertTrue(ray.raw.endswith("-BOM"))

    def test_dns_provider_is_separate_from_edge(self):
        ev = detect([dns(ns=["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"])])   # sirf DNS, koi HTTP nahi
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].role, "dns-provider")
        self.assertIn("+1 more", ev[0].raw)

    def test_bot_cookie_is_medium_waf_not_proof(self):
        ev = detect(CLOUDFLARE)
        c = by_signal(ev, "cookie __cf_bm")[0]
        self.assertEqual((c.role, c.confidence), ("waf", "medium"))

    def test_header_names_are_case_insensitive(self):
        ev = detect([http(hop([("CF-RAY", "abc-BOM"), ("Server", "Cloudflare")]))])
        self.assertTrue(by_signal(ev, "cf-ray"))
        self.assertTrue(by_signal(ev, "header server"))

    def test_nginx_is_only_medium_and_says_nothing_about_edge_or_origin(self):
        ev = detect([http(hop([("Server", "nginx/1.10.3 (Ubuntu)")]))])
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0].component, ev[0].role, ev[0].confidence), ("nginx", "reverse-proxy", "medium"))
        self.assertIn("nginx/1.10.3", ev[0].raw)

    def test_nginx_behind_cloudflare_reports_both_separately(self):
        ev = detect([http(hop([("server", "nginx"), ("cf-ray", "x-BOM")]))])
        self.assertEqual({x["component"] for x in summarize(ev)}, {"nginx", "cloudflare"})

    def test_cloudfront(self):
        ev = detect([dns(cnames=[("www.example.com", "d111abc.cloudfront.net")]),
                     http(hop([("x-amz-cf-id", "abc"), ("via", "1.1 abc.cloudfront.net (CloudFront)"),
                               ("x-cache", "Hit from cloudfront")]))])
        s = summarize(ev)
        self.assertEqual(s[0]["component"], "cloudfront")
        self.assertEqual(s[0]["layers"], ["dns", "http"] if s[0]["layers"][0] == "dns" else ["http", "dns"])
        self.assertGreaterEqual(s[0]["signals"], 4)

    def test_github_style_response_matches_nothing(self):
        # asli github.com output: server: github.com, secure cookies. Tool kuch invent nahi karta.
        ev = detect([http(hop([("server", "github.com"), ("content-type", "text/html")],
                              cookies=["_gh_sess", "_octo", "logged_in"]))])
        self.assertEqual(ev, [])

    def test_block_page_body(self):
        ev = detect([http(hop([("server", "cloudflare")], status=403,
                              body="<title>Attention Required! | Cloudflare</title>"))])
        b = by_signal(ev, "body matches")[0]
        self.assertEqual((b.role, b.confidence), ("waf", "high"))

    def test_failed_layers_do_not_crash(self):
        bad = [LayerResult(layer="dns", ok=False, error="NXDOMAIN: x"),
               LayerResult(layer="http", ok=False, data={"hops": [{"url": "x", "error": "TIMEOUT", "message": "m"}]})]
        self.assertEqual(detect(bad), [])
        self.assertEqual(detect([]), [])

    def test_sorted_high_before_medium(self):
        ev = detect(CLOUDFLARE)
        ranks = [engine.CONFIDENCE_RANK[e.confidence] for e in ev]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_summary_never_upgrades_confidence(self):
        ev = detect([http(hop([("server", "nginx")]))])
        self.assertEqual(summarize(ev)[0]["confidence"], "medium")


class SignatureFileTests(unittest.TestCase):
    def write(self, text):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        Path(tmp.name, "bad.yaml").write_text(text, encoding="utf-8")
        return tmp.name

    def test_shipped_signatures_are_valid_and_marked(self):
        sigs = load_signatures()
        self.assertGreaterEqual(len(sigs), 3)
        for s in sigs:
            for rule in s["rules"]:
                self.assertIn(rule["seen"], ("live", "docs"))

    def test_unknown_source(self):
        d = self.write("component: x\nrules:\n  - {source: http.nope, confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*unknown source"):
            load_signatures(d)

    def test_bad_confidence(self):
        d = self.write("component: x\nrules:\n  - {source: http.header, name: a, confidence: sure, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "confidence"):
            load_signatures(d)

    def test_bad_regex(self):
        d = self.write("component: x\nrules:\n  - {source: http.header, name: a, regex: '(', confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "regex"):
            load_signatures(d)

    def test_missing_seen_is_rejected(self):
        d = self.write("component: x\nrules:\n  - {source: http.header, name: a, confidence: high}\n")
        with self.assertRaisesRegex(SignatureError, "seen"):
            load_signatures(d)

    def test_header_rule_needs_name(self):
        d = self.write("component: x\nrules:\n  - {source: http.header, confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "name"):
            load_signatures(d)

    def test_invalid_yaml(self):
        d = self.write("component: [unclosed\n")
        with self.assertRaisesRegex(SignatureError, "invalid YAML"):
            load_signatures(d)

    def test_new_signature_is_just_a_file_no_code_change(self):
        d = self.write("component: acme-cdn\nrole: cdn\nrules:\n"
                       "  - {source: http.header, name: x-acme, confidence: high, seen: docs}\n")
        ev = detect([http(hop([("X-Acme", "1")]))], signatures=load_signatures(d))
        self.assertEqual(ev[0].component, "acme-cdn")


if __name__ == "__main__":
    unittest.main()
