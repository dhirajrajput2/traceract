"""Confidence evidence se upar nahi jaati: jo rule asli response pe dekha nahi gaya (seen: docs), uske bharose verdict high nahi."""
import contextlib
import io
import unittest

from tests.test_verdict import dns_ok, http_status, tcp_ok, tls_ok, verdict
from traceract import render
from traceract.detect.engine import detect
from traceract.models import Evidence
from traceract.report import to_markdown
from traceract.target import parse_target
from traceract.verdict import build_verdict

CF = [("server", "cloudflare"), ("cf-ray", "8a1f2c3d4e5f6a7b-BOM")]
BLOCK_BODY = "<html><head><title>Attention Required! | Cloudflare</title></head><body>blocked</body></html>"


def block_ev(component="cloudflare", seen="docs", conf="high"):
    return Evidence(component, "waf", "http", "body matches /attention required/", conf, "Attention Required", "", seen)


def run_403(evidence):
    return verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(403, CF, BLOCK_BODY), evidence=evidence)


class EngineCarriesSeenTests(unittest.TestCase):
    def test_evidence_knows_whether_its_rule_was_seen_live(self):
        ev = detect([dns_ok(), tcp_ok(), tls_ok(), http_status(403, CF, BLOCK_BODY)])
        header = next(e for e in ev if e.component == "cloudflare" and "cf-ray" in e.signal)
        body = next(e for e in ev if e.component == "cloudflare" and e.signal.startswith("body matches"))
        self.assertEqual(header.seen, "live")
        self.assertEqual(body.seen, "docs")

    def test_evidence_built_without_seen_counts_as_unverified(self):
        self.assertEqual(Evidence("x", "waf", "http", "s", "high", "r").seen, "")


class BlockPageCapTests(unittest.TestCase):
    def test_docs_rule_is_capped_at_medium_and_says_so(self):
        v = run_403([block_ev(seen="docs")])
        self.assertIn("Blocked by cloudflare", v.headline)        # headline wahi rehti hai
        self.assertEqual(v.confidence, "medium")
        self.assertIn("seen: docs", v.why)
        self.assertIn("capped at medium", v.why)

    def test_rule_seen_live_can_be_high(self):
        v = run_403([block_ev(seen="live")])
        self.assertEqual(v.confidence, "high")
        self.assertNotIn("capped", v.why)

    def test_unknown_seen_is_treated_as_unverified(self):
        self.assertEqual(run_403([block_ev(seen="")]).confidence, "medium")

    def test_a_live_rule_wins_over_a_docs_rule(self):
        v = run_403([block_ev("imperva", seen="docs"), block_ev("cloudflare", seen="live")])
        self.assertEqual((v.headline, v.confidence), ("Blocked by cloudflare (block page recognised)", "high"))

    def test_edge_presence_alone_is_still_low(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(403, CF, "forbidden"))
        self.assertEqual(v.confidence, "low")


class CloudflareAttributionCapTests(unittest.TestCase):
    def cdn_ev(self, seen):
        return [Evidence("cloudflare", "cdn", "http", "header cf-ray", "high", "x-BOM", "", seen)]

    def test_52x_stays_high_when_a_cloudflare_rule_was_seen_live(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(522, CF), evidence=self.cdn_ev("live"))
        self.assertEqual(v.confidence, "high")

    def test_52x_is_capped_when_cloudflare_was_detected_only_by_unverified_rules(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(522, CF), evidence=self.cdn_ev("docs"))
        self.assertEqual(v.confidence, "medium")
        self.assertIn("not yet seen live", v.why)

    def test_524_no_longer_quotes_one_exact_timeout_number(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(524, CF))
        self.assertNotIn("125", v.why)
        self.assertIn("roughly two minutes", v.why)


class DisplayTests(unittest.TestCase):
    def setUp(self):
        render.console.width = 300

    def tearDown(self):
        render.console._width = None

    def test_terminal_marks_unverified_rules(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            render.render_evidence([block_ev(seen="docs"), Evidence("cloudflare", "cdn", "http", "header cf-ray", "high", "x", "", "live")])
        lines = [l for l in out.getvalue().splitlines() if "cloudflare" in l and "=" in l]
        docs_line = next(l for l in lines if "body matches" in l)
        live_line = next(l for l in lines if "cf-ray" in l)
        self.assertIn("rule not yet seen live", docs_line)
        self.assertNotIn("rule not yet seen live", live_line)

    def test_markdown_report_has_a_rule_seen_column(self):
        results = [dns_ok(), tcp_ok(), tls_ok(), http_status(403, CF, BLOCK_BODY)]
        ev = [block_ev(seen="docs"), Evidence("cloudflare", "cdn", "http", "header cf-ray", "high", "x", "", "live")]
        t = parse_target("https://a.com")
        md = to_markdown(t, results, ev, build_verdict(results, ev, t))
        self.assertIn("| rule seen |", md)
        self.assertIn("| docs |", md)
        self.assertIn("| live |", md)


if __name__ == "__main__":
    unittest.main()
