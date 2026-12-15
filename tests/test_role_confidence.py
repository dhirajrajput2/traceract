"""Role ki apni confidence: 'cloudflare [cdn, waf]' mein waf sirf __cf_bm cookie (medium) se aaya tha, par cdn jitna pakka lagta tha."""
import contextlib
import io
import unittest

from rich.console import Console

from tests.test_detect import CLOUDFLARE
from tests.test_verdict import dns_ok
from traceract import render, ui
from traceract.detect.engine import detect, summarize
from traceract.models import Evidence
from traceract.path import build_path, format_path, role_marker


def ev(component, role, conf, seen="live"):
    return Evidence(component, role, "http", f"sig {role}", conf, "v", "", seen)


def path_of(evidence):
    return format_path(build_path([dns_ok()], evidence))


class PathRoleTests(unittest.TestCase):
    def test_a_weaker_role_gets_its_own_marker(self):
        self.assertEqual(path_of([ev("cf", "cdn", "high"), ev("cf", "waf", "medium")]), "You -> DNS -> Edge: cf [cdn, waf?] -> Origin (not directly visible)")
        self.assertEqual(path_of([ev("cf", "cdn", "high"), ev("cf", "waf", "low")]), "You -> DNS -> Edge: cf [cdn, waf??] -> Origin (not directly visible)")

    def test_equal_roles_stay_unmarked(self):
        self.assertIn("Edge: cf [cdn, waf]", path_of([ev("cf", "cdn", "high"), ev("cf", "waf", "high")]))

    def test_a_single_weak_role_is_marked_once_on_the_node_not_twice(self):
        p = path_of([ev("x", "waf", "medium")])
        self.assertIn("Edge: x? [waf]", p)
        self.assertNotIn("waf?", p)

    def test_best_evidence_per_role_wins(self):
        p = path_of([ev("cf", "cdn", "high"), ev("cf", "waf", "low"), ev("cf", "waf", "medium")])
        self.assertIn("[cdn, waf?]", p)                              # low nahi, role ka best (medium)

    def test_proxy_tier_confidence_comes_from_its_own_role(self):
        # component ke edge role high hain, par reverse-proxy role sirf medium: Proxy node '?' lagna chahiye
        p = path_of([ev("both", "cdn", "high"), ev("both", "reverse-proxy", "medium")])
        self.assertEqual(p.count("both"), 1)                         # ek hi baar (Edge mein)

    def test_origin_marker_uses_the_origin_role_confidence(self):
        self.assertIn("Origin: app?", path_of([ev("app", "origin", "medium")]))

    def test_role_marker_helper(self):
        self.assertEqual([role_marker("high", "high"), role_marker("medium", "high"), role_marker("low", "high"),
                          role_marker("medium", "medium")], ["", "?", "??", ""])

    def test_real_cloudflare_fixture(self):
        nodes = [n.label for n in build_path(CLOUDFLARE, detect(CLOUDFLARE))]
        self.assertIn("Edge: cloudflare [cdn, waf?]", nodes)


class InFrontBasisTests(unittest.TestCase):
    """Table 'raaste mein kaun hai' ka hai: DNS host hona us claim ka saboot nahi, aur 'why' bhi raaste wale signal se aani chahiye."""

    def test_why_comes_from_the_traffic_role_not_from_the_dns_signal(self):
        dns = Evidence("cf", "dns-provider", "dns", "NS (nameserver)", "high", "ns3.cloudflare.com", "", "live")
        cdn = Evidence("cf", "cdn", "http", "header cf-ray", "high", "abc-BOM", "", "live")
        row = ui.in_front_rows([dns, cdn])[0]
        self.assertTrue(row["why"].startswith("header cf-ray"))
        self.assertEqual(row["what"], "CDN, hosts the DNS")                 # raaste ke roles pehle, DNS aakhir mein

    def test_dns_hosting_cannot_make_a_weak_path_claim_look_sure(self):
        dns = Evidence("cf", "dns-provider", "dns", "NS", "high", "ns1.x.com", "", "live")
        cdn = Evidence("cf", "cdn", "http", "header cf-ray", "medium", "abc", "", "live")
        row = ui.in_front_rows([dns, cdn])[0]
        self.assertEqual(row["sure"], "likely")                             # DNS high hai, par traffic wala claim medium
        self.assertEqual(row["what"], "CDN, hosts the DNS")                 # DNS role high hai, medium se kam nahi

    def test_a_dns_only_component_is_still_listed_for_what_it_is(self):
        row = ui.in_front_rows([Evidence("cf", "dns-provider", "dns", "NS", "high", "ns1.x.com", "", "live")])[0]
        self.assertEqual((row["what"], row["sure"], row["why"]), ("hosts the DNS", "sure", "NS = ns1.x.com"))

    def test_real_cloudflare_fixture_explains_itself_with_a_header(self):
        row = next(r for r in ui.in_front_rows(detect(CLOUDFLARE)) if r["component"] == "cloudflare")
        self.assertTrue(row["why"].startswith("header"))
        self.assertIn("web firewall (likely)", row["what"])
        self.assertTrue(row["what"].endswith("hosts the DNS"))


class SummaryAndTableTests(unittest.TestCase):
    def test_summarize_reports_confidence_per_role(self):
        s = summarize([ev("cf", "cdn", "high"), ev("cf", "waf", "medium"), ev("cf", "waf", "low")])[0]
        self.assertEqual(s["confidence"], "high")                    # component ki confidence pehle jaisi
        self.assertEqual(s["role_confidence"], {"cdn": "high", "waf": "medium"})
        self.assertEqual(s["roles"], ["cdn", "waf"])                 # purana key badla nahi

    def test_in_front_table_qualifies_the_weaker_role(self):
        row = ui.in_front_rows([ev("cf", "cdn", "high"), ev("cf", "waf", "medium")])[0]
        self.assertEqual((row["sure"], row["what"]), ("sure", "CDN, web firewall (likely)"))
        row = ui.in_front_rows([ev("cf", "cdn", "high"), ev("cf", "waf", "low")])[0]
        self.assertEqual(row["what"], "CDN, web firewall (guess)")
        row = ui.in_front_rows([ev("cf", "cdn", "high"), ev("cf", "waf", "high")])[0]
        self.assertEqual(row["what"], "CDN, web firewall")

    def test_detected_line_marks_the_weaker_role(self):
        out = io.StringIO()
        render.console.width = 200
        try:
            with contextlib.redirect_stdout(out):
                render.render_evidence([ev("cf", "cdn", "high"), ev("cf", "waf", "medium")])
        finally:
            render.console._width = None
        line = next(l for l in out.getvalue().splitlines() if "DETECTED" in l)
        self.assertIn("roles: cdn, waf?", line)

    def test_all_three_views_agree_on_the_real_cloudflare_fixture(self):
        evidence = detect(CLOUDFLARE)
        self.assertIn("waf?", format_path(build_path(CLOUDFLARE, evidence)))
        row = next(r for r in ui.in_front_rows(evidence) if r["component"] == "cloudflare")
        self.assertIn("web firewall (likely)", row["what"])
        cf = next(s for s in summarize(evidence) if s["component"] == "cloudflare")
        self.assertEqual(cf["role_confidence"]["waf"], "medium")


if __name__ == "__main__":
    unittest.main()
