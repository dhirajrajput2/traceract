"""Stage 8 ke tests: path map aur markdown report."""
import json
import threading
import unittest
from dataclasses import asdict
from http.server import ThreadingHTTPServer

from traceract.detect.engine import detect
from traceract.layers import http_layer
from traceract.models import Evidence, LayerResult
from traceract.path import build_path, format_path
from traceract.report import to_markdown
from traceract.target import parse_target
from traceract.verdict import build_verdict
from tests.test_detect import AWS, CLOUDFLARE, dns, hop, http
from tests.test_http import Handler
from tests.test_verdict import dns_ok, res, tcp_ok, tls_fail, tls_ok


def path_of(results, evidence=None):
    return format_path(build_path(results, detect(results) if evidence is None else evidence))


class PathTests(unittest.TestCase):
    def test_cloudflare_real_output(self):
        self.assertEqual(path_of(CLOUDFLARE),
                         "You -> DNS (cloudflare) -> Edge: cloudflare [cdn, waf?] -> Origin (not directly visible)")   # waf sirf __cf_bm cookie (medium) se

    def test_aws_real_output(self):
        self.assertEqual(path_of(AWS), "You -> DNS -> Edge: cloudfront [cdn] -> Origin (not directly visible)")

    def test_python_org_like_multi_tier(self):
        results = [
            dns(cnames=[("www.python.org", "dualstack.python.map.fastly.net")]),
            http(hop([("via", "1.1 varnish, 1.1 varnish"), ("server", "nginx"),
                      ("x-served-by", "cache-iad-kcgs7200063-IAD, cache-qao-vabb43000"),
                      ("x-timer", "S1796795670.777264,VS0,VE308")])),
        ]
        p = path_of(results)
        self.assertEqual(p, "You -> DNS -> Edge: fastly [cdn] -> Proxy: nginx? -> Proxy: varnish? -> "
                            "Origin (not directly visible)")

    def test_dns_provider_alone_does_not_invent_an_edge(self):
        p = path_of([dns(ns=["ada.ns.cloudflare.com"])])
        self.assertIn("DNS (cloudflare)", p)
        self.assertNotIn("Edge", p)

    def test_dns_failure_stops_immediately(self):
        r = [res("dns", "NXDOMAIN")]
        self.assertEqual(path_of(r), "You -> x DNS FAIL (NXDOMAIN)")

    def test_tcp_timeout_shows_firewall_as_a_low_confidence_guess(self):
        tcp = LayerResult(layer="tcp", ok=False, error="x", error_kind="TIMEOUT", data={"attempts": [
            {"ip": "10.255.255.1", "ok": False, "kind": "TIMEOUT"}]})
        self.assertEqual(path_of([dns_ok(), tcp]), "You -> DNS -> Firewall?? -> x TCP FAIL (TIMEOUT)")

    def test_refused_does_not_invent_a_firewall(self):
        tcp = LayerResult(layer="tcp", ok=False, error="x", error_kind="REFUSED", data={"attempts": [
            {"ip": "1.1.1.1", "ok": False, "kind": "REFUSED"}]})
        self.assertEqual(path_of([dns_ok(), tcp]), "You -> DNS -> x TCP FAIL (REFUSED)")

    def test_tls_failure_keeps_known_edge_from_dns(self):
        results = [dns(cnames=[("a.com", "x.cloudfront.net")]), tcp_ok(), res("tls", "CERT_EXPIRED")]
        self.assertEqual(path_of(results), "You -> DNS -> Edge: cloudfront [cdn] -> x TLS FAIL (CERT_EXPIRED)")

    def test_http_403_ends_with_a_stop_marker_after_the_edge(self):
        h = res("http", "HTTP_403", data={"hops": [hop([("server", "cloudflare"), ("cf-ray", "x-BOM")], status=403)]})
        p = path_of([dns_ok(), tcp_ok(), tls_ok(), h])
        self.assertEqual(p, "You -> DNS -> Edge: cloudflare [cdn] -> x HTTP FAIL (HTTP_403)")

    def test_confidence_markers(self):
        ev = [Evidence("alpha", "reverse-proxy", "http", "s", "medium", "r"),
              Evidence("beta", "load-balancer", "http", "s", "low", "r"),
              Evidence("gamma", "cdn", "http", "s", "high", "r")]
        p = format_path(build_path([dns_ok(), tcp_ok(), tls_ok(), res("http", data={"hops": []})], ev))
        self.assertEqual(p, "You -> DNS -> Edge: gamma [cdn] -> LB: beta?? -> Proxy: alpha? -> Origin (not directly visible)")

    def test_component_with_edge_and_proxy_roles_is_listed_once(self):
        ev = [Evidence("both", "cdn", "http", "s", "high", "r"), Evidence("both", "reverse-proxy", "http", "s2", "high", "r")]
        p = format_path(build_path([dns_ok()], ev))
        self.assertEqual(p.count("both"), 1)


class CookieHandler(Handler):
    def do_GET(self):
        if self.path == "/secret":
            self._send(200, b"<html>ok</html>", [("Content-Type", "text/html"), ("Server", "nginx"),
                                                 ("Set-Cookie", "sess=SECRETTOKEN123; HttpOnly; Secure")])
        elif self.path == "/quoted-secret":
            self._send(200, b"<html>ok</html>", [("Content-Type", "text/html"),
                                                 ("Set-Cookie", 'sess="abc; session=SECRETTOKEN123"; Secure')])
        else:
            super().do_GET()


class ReportTests(unittest.TestCase):
    def md(self, results, **kw):
        ev = detect(results)
        v = build_verdict(results, ev, parse_target("https://cloudflare.com"))
        return to_markdown(parse_target("https://cloudflare.com"), results, ev, v, generated="2026-12-10 00:00 UTC")

    def test_pass_report_has_all_sections(self):
        results = [dns_ok(), tcp_ok(), tls_ok(), CLOUDFLARE[1]]
        md = self.md(CLOUDFLARE)
        for part in ("# traceract report: https://cloudflare.com:443/", "Generated 2026-12-10 00:00 UTC",
                     "## Verdict", "## Path", "## Layers", "| dns | ok", "## Evidence", "| high | cloudflare",
                     "## HTTP hops", "## Limits", "never stored"):
            self.assertIn(part, md)
        self.assertIn("You -> DNS (cloudflare) -> Edge: cloudflare", md)

    def test_layer_table_shows_the_reported_wall_duration(self):
        # B5: markdown table wahi duration dikhata hai jo JSON/terminal dikhate hain (r.duration_ms).
        results = [dns_ok(), tcp_ok(), tls_ok(), CLOUDFLARE[1]]
        results[0].duration_ms = 1234.56
        self.assertIn("| dns | ok | 1234.6 |", self.md(results))

    def test_ipv6_heading_uses_brackets_and_omits_the_query(self):
        # C6: server-controlled query heading mein na jaaye, par brackets sahi hon.
        t = parse_target("http://[::1]:8080/a?token=SECRET")
        results = [res("dns", data={"skipped": True, "reason": "host is already an IP address, no DNS needed"}),
                   tcp_ok(), res("tls", data={"skipped": True, "reason": "plain http: no TLS on this connection"}),
                   res("http", data={"hops": [{"url": "http://[::1]:8080/a?token=SECRET", "status": 200,
                                               "reason": "OK"}]})]
        md = to_markdown(t, results, [], build_verdict(results, [], t))
        self.assertIn("# traceract report: http://[::1]:8080/a", md)
        self.assertNotIn("# traceract report: http://::1", md)
        self.assertNotIn("SECRET", md.split("## Verdict", 1)[0])   # heading mein query nahi

    def test_skipped_dns_detail_uses_the_layer_reason(self):
        # C3/D3: IP target ke report table mein "1 address(es)" nahi, asli reason.
        t = parse_target("http://127.0.0.1:8080/")
        results = [res("dns", data={"skipped": True, "reason": "host is already an IP address, no DNS needed",
                                    "addresses": [{"ip": "127.0.0.1"}]}),
                   tcp_ok(), res("tls", data={"skipped": True, "reason": "plain http: no TLS on this connection"}),
                   res("http", data={"hops": [{"url": "http://127.0.0.1:8080/", "status": 200, "reason": "OK"}]})]
        md = to_markdown(t, results, [], build_verdict(results, [], t))
        self.assertIn("host is already an IP address", md)
        self.assertNotIn("1 address(es)", md)

    def test_tls_public_bundle_note_is_in_the_layer_table(self):
        # C1: markdown table bhi bataye ki chain public bundle se verify hui par local store nahi bana paya.
        t = parse_target("https://a.com/")
        r = tls_fail("UNTRUSTED_ISSUER")
        r.data["public_bundle_ok"] = True
        results = [dns_ok(), tcp_ok(), r]
        md = to_markdown(t, results, [], build_verdict(results, [], t))
        self.assertIn("chain verifies with the public bundle", md)

    def test_failure_report_shows_guess_note_and_low_confidence(self):
        tcp = LayerResult(layer="tcp", ok=False, error="x", error_kind="TIMEOUT", data={
            "port": 81, "attempts": [{"ip": "10.255.255.1", "ok": False, "kind": "TIMEOUT"}]})
        md = self.md([dns_ok(), tcp])
        self.assertIn("confidence: low", md)
        self.assertIn("Guess only (firewall)", md)
        self.assertIn("Firewall??", md)
        self.assertIn("1. Try from another network", md)

    def test_pipes_in_values_are_escaped(self):
        ev = [Evidence("x", "waf", "http", "body | matches", "high", "a|b")]
        v = build_verdict([dns_ok()], ev, None)
        md = to_markdown(parse_target("https://a.com"), [dns_ok()], ev, v)
        self.assertIn("body \\| matches", md)
        self.assertIn("a\\|b", md)

    def test_no_evidence_message(self):
        md = to_markdown(parse_target("https://a.com"), [dns_ok()], [], build_verdict([dns_ok()], [], None))
        self.assertIn("does not mean none exists", md)

    def _cookie_run(self, path):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), CookieHandler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            t = parse_target(f"http://127.0.0.1:{srv.server_address[1]}{path}")
            prior = [LayerResult(layer="tcp", ok=True, data={"connected_ip": "127.0.0.1"})]
            h = http_layer.run(t, 5, prior=prior)
        finally:
            srv.shutdown(); srv.server_close()
        results = [dns_ok(), tcp_ok(), res("tls", data={"skipped": True}), h]
        ev = detect(results)
        v = build_verdict(results, ev, t)
        md = to_markdown(t, results, ev, v)
        as_json = json.dumps({"results": [asdict(r) for r in results], "evidence": [asdict(e) for e in ev],
                              "verdict": asdict(v)})
        return h, md, as_json

    def test_cookie_values_never_reach_markdown_or_json_end_to_end(self):
        h, md, as_json = self._cookie_run("/secret")
        self.assertTrue(h.ok)
        self.assertNotIn("SECRETTOKEN123", md)
        self.assertNotIn("SECRETTOKEN123", as_json)
        self.assertIn("sess", md)                 # naam dikhta hai, value nahi
        self.assertIn("(httponly,secure)", md)

    def test_quoted_semicolon_cookie_value_never_reaches_markdown_or_json(self):
        h, md, as_json = self._cookie_run("/quoted-secret")
        self.assertTrue(h.ok)
        self.assertNotIn("SECRETTOKEN123", md)
        self.assertNotIn("SECRETTOKEN123", as_json)
        self.assertIn("sess", md)


if __name__ == "__main__":
    unittest.main()
