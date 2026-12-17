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

    def test_cookie_evidence_never_shows_cookie_value(self):
        c = by_signal(detect(CLOUDFLARE), "cookie __cf_bm")[0]
        self.assertEqual(c.raw, "(value hidden)")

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


def tcp(*kinds):
    return LayerResult(layer="tcp", ok=False, error="x", data={
        "attempts": [{"ip": f"10.0.0.{i}", "ok": k is None, "kind": k} for i, k in enumerate(kinds, 1)]})


# aws.amazon.com ka asli run (tere paste kiye output se, 2026-12-09)
AWS = [
    dns(cnames=[("aws.amazon.com", "tp.8e49140c2-frontier.amazon.com"),
                ("tp.8e49140c2-frontier.amazon.com", "dr49lng3n1n2s.cloudfront.net")],
        ns=["ns-1447.awsdns-52.org"]),
    http(hop([("content-type", "text/html;charset=utf-8"), ("server", "Server"),
              ("x-cache", "Miss from cloudfront"),
              ("via", "1.1 080f0f4293eb18c5c10e07837c1c5416.cloudfront.net (CloudFront)"),
              ("x-amz-cf-id", "CBTkuGXCq2fAGKXNkGzzT4c-FWq-Y-6QTcmuBAW7As8pYz0DbSh7tw=="),
              ("x-amz-cf-pop", "BOM78-P4")], cookies=["aws-priv", "aws_lang"])),
]


class Stage6Tests(unittest.TestCase):
    def components(self, results):
        return {s["component"]: s for s in summarize(detect(results))}

    def test_aws_real_output_is_cloudfront_only(self):
        c = self.components(AWS)
        self.assertEqual(list(c), ["cloudfront"])
        self.assertEqual((c["cloudfront"]["confidence"], c["cloudfront"]["signals"]), ("high", 5))

    def test_server_header_masked_by_aws_gives_no_false_positive(self):
        # aws.amazon.com ne 'server: Server' bheja: koi component isse match nahi hona chahiye
        self.assertFalse(by_signal(detect(AWS), "header server"))

    def test_x_served_by_marketing_site_is_not_fastly(self):
        # asli cloudflare.com ne 'x-served-by: marketing-site' bheja. Fastly nahi hai.
        self.assertNotIn("fastly", self.components(CLOUDFLARE))

    def test_fastly_node_name_pattern(self):
        c = self.components([http(hop([("x-served-by", "cache-bom4721-BOM"), ("x-timer", "S1796795138.1,VS0,VE2")]))])
        self.assertEqual(c["fastly"]["confidence"], "medium")
        self.assertEqual(c["fastly"]["signals"], 2)

    def test_fastly_request_id_is_high(self):
        c = self.components([http(hop([("X-Fastly-Request-ID", "abc")]))])
        self.assertEqual(c["fastly"]["confidence"], "high")

    def test_varnish_alone_is_not_fastly(self):
        c = self.components([http(hop([("via", "1.1 varnish (Varnish/6.0)"), ("x-varnish", "123 456")]))])
        self.assertEqual(list(c), ["varnish"])

    def test_akamai(self):
        c = self.components([dns(cnames=[("www.example.com", "www.example.com.edgekey.net")]),
                             http(hop([("server", "AkamaiGHost"), ("X-Akamai-Transformed", "9 0 0 pmb=mRUM,1")],
                                      cookies=["ak_bmsc"]))])
        self.assertEqual(c["akamai"]["confidence"], "high")
        self.assertGreaterEqual(c["akamai"]["signals"], 4)

    def test_akamai_block_page_reference(self):
        ev = detect([http(hop([], status=403, body='Access Denied. Reference #18.2d351ab8.1557333295.a4e16ab'))])
        b = by_signal(ev, "body matches")[0]
        self.assertEqual((b.component, b.role, b.confidence), ("akamai", "waf", "medium"))

    def test_sucuri(self):
        c = self.components([http(hop([("Server", "Sucuri/Cloudproxy"), ("X-Sucuri-ID", "11005")]))])
        self.assertEqual(c["sucuri"]["confidence"], "high")

    def test_imperva(self):
        c = self.components([dns(cnames=[("a.com", "x.incapdns.net")]),
                             http(hop([("X-Iinfo", "1-2-3 NNNN CT(0 0 0)")], cookies=["visid_incap_123", "incap_ses_9_123"]))])
        self.assertEqual(c["imperva"]["confidence"], "high")
        self.assertEqual(c["imperva"]["signals"], 3)   # cname, x-iinfo, cookies (ek rule, do cookies)

    def test_aws_alb_cookie_only_is_medium_load_balancer(self):
        ev = detect([http(hop([("server", "nginx")], cookies=["AWSALB", "AWSALBCORS"]))])
        alb = [e for e in ev if e.component == "aws-alb"]
        self.assertEqual((alb[0].role, alb[0].confidence), ("load-balancer", "medium"))

    def test_alb_error_server_header(self):
        c = self.components([http(hop([("server", "awselb/2.0")], status=502))])
        self.assertEqual(c["aws-alb"]["confidence"], "high")

    def test_tcp_timeout_is_low_confidence_firewall_guess(self):
        ev = detect([tcp("TIMEOUT", "TIMEOUT")])
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0].component, ev[0].role, ev[0].confidence, ev[0].layer),
                         ("firewall", "firewall", "low", "tcp"))
        self.assertEqual(ev[0].raw, "TIMEOUT on 2 IPs")

    def test_tcp_refused_is_not_a_firewall(self):
        self.assertEqual(detect([tcp("REFUSED")]), [])

    def test_low_confidence_is_never_upgraded(self):
        self.assertEqual(summarize(detect([tcp("TIMEOUT")]))[0]["confidence"], "low")

    def test_all_shipped_components_have_at_least_one_rule_and_a_note_for_low(self):
        for s in load_signatures():
            self.assertTrue(s["rules"])
            for r in s["rules"]:
                if r["confidence"] == "low":
                    self.assertTrue(r.get("note"), f"{s['file']}: low-confidence rule needs a note explaining limits")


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

    # Stage 15 C5: bad types/bytes CLI traceback nahi, file ka naam ke saath SignatureError.
    def write_bytes(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        Path(tmp.name, "bad.yaml").write_bytes(data)
        return tmp.name

    def test_non_utf8_file_is_a_clean_signature_error(self):
        d = self.write_bytes(b"component: caf\xe9\nrules: []\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*UTF-8"):
            load_signatures(d)

    def test_list_valued_role_is_rejected(self):
        d = self.write("component: x\nrole: [cdn]\nrules:\n"
                       "  - {source: http.header, name: a, confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*role"):
            load_signatures(d)

    def test_list_valued_confidence_is_rejected(self):
        d = self.write("component: x\nrules:\n"
                       "  - {source: http.header, name: a, confidence: [high], seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*confidence"):
            load_signatures(d)

    def test_list_valued_source_is_rejected(self):
        d = self.write("component: x\nrules:\n"
                       "  - {source: [http.header], name: a, confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*unknown source"):
            load_signatures(d)

    def test_non_string_name_is_rejected(self):
        d = self.write("component: x\nrules:\n"
                       "  - {source: http.header, name: 1, confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*'name' must be a string"):
            load_signatures(d)

    def test_non_string_component_is_rejected(self):
        d = self.write("component: 5\nrules:\n"
                       "  - {source: http.header, name: a, confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*'component' must be a non-empty string"):
            load_signatures(d)

    def test_rules_must_be_a_list(self):
        d = self.write("component: x\nrules: 5\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*'rules' list"):
            load_signatures(d)

    def test_http_body_rule_needs_a_regex(self):
        d = self.write("component: x\nrules:\n  - {source: http.body, confidence: high, seen: docs}\n")
        with self.assertRaisesRegex(SignatureError, "bad.yaml.*http.body.*regex"):
            load_signatures(d)

    def test_http_body_rule_with_a_regex_still_works(self):
        d = self.write("component: x\nrules:\n"
                       "  - {source: http.body, regex: 'acme', confidence: docs, seen: docs}\n")
        # confidence pehle hi reject ho jaata hai; sahi file se match chalta hai.
        with self.assertRaisesRegex(SignatureError, "confidence"):
            load_signatures(d)
        d2 = self.write("component: x\nrules:\n"
                        "  - {source: http.body, regex: 'acme', confidence: low, seen: docs, note: test}\n")
        ev = detect([http(hop([], body="hello acme"))], signatures=load_signatures(d2))
        self.assertEqual(ev[0].raw, "acme")

    def test_new_signature_is_just_a_file_no_code_change(self):
        d = self.write("component: acme-cdn\nrole: cdn\nrules:\n"
                       "  - {source: http.header, name: x-acme, confidence: high, seen: docs}\n")
        ev = detect([http(hop([("X-Acme", "1")]))], signatures=load_signatures(d))
        self.assertEqual(ev[0].component, "acme-cdn")


if __name__ == "__main__":
    unittest.main()
