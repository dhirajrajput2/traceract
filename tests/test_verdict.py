"""Verdict engine ke tests. Scenarios tere asli runs se (10.255.255.1 timeout, badssl, httpbin 403, aws.amazon.com)."""
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from traceract.detect.engine import detect
from traceract.layers import http_layer
from traceract.models import Evidence, LayerResult
from traceract.target import parse_target
from traceract.verdict import build_verdict
from tests.test_http import Handler

GENERIC = ("DNS lookup failed (", "TCP connect failed (", "TLS failed (", "HTTP request failed (")


def res(layer, kind=None, data=None, ok=None):
    ok = (kind is None) if ok is None else ok
    return LayerResult(layer=layer, ok=ok, data=data or {}, error=f"{kind}: raw" if kind else None, error_kind=kind)


def dns_ok():
    return res("dns", data={"resolver": ["192.168.29.1"], "addresses": [{"ip": "1.2.3.4"}]})


def tcp_ok():
    return res("tcp", data={"port": 443, "attempts": [{"ip": "1.2.3.4", "ok": True}], "connected_ip": "1.2.3.4"})


def tls_ok(days=60):
    return res("tls", data={"ip": "1.2.3.4", "verified": True, "tls_version": "TLSv1.3",
                            "cert": {"subject_cn": "a.com", "not_after": "2027-02-01T00:00:00+00:00", "days_left": days}})


CERT = {"subject_cn": "*.badssl.com", "issuer_cn": "Some CA", "not_before": "2015-04-09T00:00:00+00:00",
        "not_after": "2015-04-12T00:00:00+00:00", "days_left": -4258, "san_dns": ["*.badssl.com", "badssl.com"],
        "san_ip": []}


def tls_fail(kind):
    return res("tls", kind, data={"ip": "104.154.89.105", "tls_version": "TLSv1.2", "cert": dict(CERT)})


def tcp_fail(kind, ips=("1.2.3.4",)):
    return res("tcp", kind, data={"port": 443, "attempts": [{"ip": i, "ok": False, "kind": kind, "ms": 1} for i in ips]})


def http_status(status, headers=(), body=None, reason="X"):
    hop = {"url": "https://a.com/", "status": status, "reason": reason, "headers": [list(h) for h in headers],
           "cookies": [], "body_snippet": body}
    return res("http", f"HTTP_{status}", data={"hops": [hop]})


def verdict(*results, evidence=None):
    return build_verdict(list(results), evidence or detect(list(results)), parse_target("https://a.com"))


class DnsVerdicts(unittest.TestCase):
    def test_nxdomain(self):
        v = verdict(res("dns", "NXDOMAIN", data={"resolver": ["192.168.29.1"]}))
        self.assertEqual((v.failed_layer, v.code, v.confidence), ("dns", "NXDOMAIN", "high"))
        self.assertIn("192.168.29.1", v.why)
        self.assertIn("a.com", v.why)

    def test_servfail_is_medium(self):
        self.assertEqual(verdict(res("dns", "SERVFAIL")).confidence, "medium")

    def test_nodata(self):
        self.assertIn("no address records", verdict(res("dns", "NODATA")).headline)


class TcpVerdicts(unittest.TestCase):
    def test_refused_is_high_and_mentions_both_explanations(self):
        v = verdict(dns_ok(), tcp_fail("REFUSED"))
        self.assertEqual(v.confidence, "high")
        self.assertIn("firewall", v.why)

    def test_real_timeout_on_private_ip_is_low_and_honest(self):
        # tera asli run: 10.255.255.1:81 timeout
        tcp = res("tcp", "TIMEOUT", data={"port": 81, "attempts": [
            {"ip": "10.255.255.1", "ok": False, "kind": "TIMEOUT", "ms": 3001}]})
        v = verdict(res("dns"), tcp)
        self.assertEqual((v.confidence, v.code), ("low", "TIMEOUT"))
        self.assertIn("a guess", v.why)
        self.assertIn("RFC 1918", v.why)
        self.assertTrue(any("firewall" in b for b in v.based_on))

    def test_timeout_on_public_ip_has_no_private_hint(self):
        v = verdict(dns_ok(), tcp_fail("TIMEOUT", ips=("8.8.8.8",)))
        self.assertNotIn("RFC 1918", v.why)

    def test_unreachable_v6_hint(self):
        v = verdict(dns_ok(), tcp_fail("UNREACHABLE", ips=("2600::1",)))
        self.assertIn("IPv6", v.why)

    def test_mixed_lists_each_ip(self):
        tcp = res("tcp", "MIXED", data={"port": 443, "attempts": [
            {"ip": "1.1.1.1", "ok": False, "kind": "TIMEOUT"}, {"ip": "2.2.2.2", "ok": False, "kind": "REFUSED"}]})
        v = verdict(dns_ok(), tcp)
        self.assertIn("1.1.1.1=TIMEOUT", v.why)
        self.assertIn("2.2.2.2=REFUSED", v.why)


class TlsVerdicts(unittest.TestCase):
    def test_untrusted_issuer_headline_is_about_this_client(self):
        # C1: box headline "BROKE AT TLS" ke saath ab yeh saaf bolta hai ki verdict is client ka hai.
        v = verdict(dns_ok(), tcp_ok(), tls_fail("UNTRUSTED_ISSUER"))
        self.assertIn("for this client", v.headline)
        self.assertIn("--cafile", " ".join(v.next_checks))
        self.assertIn("browser", " ".join(v.next_checks).lower())
        self.assertEqual(v.confidence, "medium")

    def test_public_bundle_success_is_reported_as_a_local_trust_store_problem(self):
        # C1: chain public bundle se verify ho gayi -> cause "is machine ka store", cert nahi.
        r = tls_fail("UNTRUSTED_ISSUER")
        r.data["public_bundle_ok"] = True
        v = verdict(dns_ok(), tcp_ok(), r)
        self.assertIn("public bundle", v.headline)
        self.assertIn("trust store", v.why)
        self.assertEqual(v.confidence, "medium")
        self.assertIn("--cafile", " ".join(v.next_checks))

    def test_public_bundle_failure_is_said_out_loud(self):
        r = tls_fail("UNTRUSTED_ISSUER")
        r.data["public_bundle_ok"] = False
        v = verdict(dns_ok(), tcp_ok(), r)
        self.assertIn("public CA bundle also could not verify", v.why)

    def test_no_public_bundle_result_keeps_the_two_causes_balanced(self):
        v = verdict(dns_ok(), tcp_ok(), tls_fail("UNTRUSTED_ISSUER"))
        self.assertIn("intermediate", v.why.lower())
        self.assertNotIn("public CA bundle also", v.why)

    def test_expired_uses_cert_data(self):
        v = verdict(dns_ok(), tcp_ok(), tls_fail("CERT_EXPIRED"))
        self.assertEqual((v.failed_layer, v.confidence), ("tls", "high"))
        self.assertIn("4258 days ago", v.headline)
        self.assertIn("2015-04-12", v.why)

    def test_hostname_mismatch_lists_san(self):
        v = verdict(dns_ok(), tcp_ok(), tls_fail("HOSTNAME_MISMATCH"))
        self.assertIn("*.badssl.com, badssl.com", v.why)
        self.assertIn("'a.com'", v.why)

    def test_untrusted_issuer_is_only_medium_because_causes_look_identical(self):
        v = verdict(dns_ok(), tcp_ok(), tls_fail("UNTRUSTED_ISSUER"))
        self.assertEqual(v.confidence, "medium")
        self.assertIn("intermediate", v.why)

    def test_inconclusive_says_not_a_cert_verdict(self):
        v = verdict(dns_ok(), tcp_ok(), tls_fail("VERIFY_INCONCLUSIVE"))
        self.assertEqual(v.confidence, "low")
        self.assertIn("NOT a certificate verdict", v.why)

    def test_reset_is_low(self):
        self.assertEqual(verdict(dns_ok(), tcp_ok(), res("tls", "RESET")).confidence, "low")


class HttpVerdicts(unittest.TestCase):
    def test_cloudflare_block_page_is_capped_at_medium_while_its_rule_is_unverified(self):
        # block-page rule 'seen: docs' hai: asli block page pe dekha nahi gaya, isliye high nahi ho sakta
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(
            403, [("server", "cloudflare"), ("cf-ray", "x-BOM")], "<title>Attention Required! | Cloudflare</title>"))
        self.assertEqual(v.confidence, "medium")
        self.assertIn("capped at medium", v.why)
        self.assertIn("Blocked by cloudflare", v.headline)
        self.assertTrue(any("body matches" in b for b in v.based_on))
        self.assertIn("User-Agent", v.why)

    def test_403_with_only_edge_presence_is_low_never_high(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(403, [("server", "cloudflare"), ("cf-ray", "x-BOM")], "forbidden"))
        self.assertEqual(v.confidence, "low")
        self.assertIn("cloudflare", v.headline)
        self.assertIn("no block page was recognised", v.why)

    def test_plain_403_without_evidence(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(403, [("content-type", "text/html")]))
        self.assertEqual(v.confidence, "low")
        self.assertIn("does not prove there is none", v.why)

    def test_502_behind_cloudfront(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(
            502, [("via", "1.1 abc.cloudfront.net (CloudFront)"), ("x-amz-cf-id", "z")]))
        self.assertEqual(v.confidence, "medium")
        self.assertIn("cloudfront", v.headline)
        self.assertIn("behind it", v.why)

    def test_502_without_any_proxy_evidence_is_low_and_unconfirmed(self):
        # tera asli run: httpbin.org/status/502 -- koi CDN/proxy signature nahi, aur server ye 502 jaan-boojh ke deta hai
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(502, [("content-type", "text/html; charset=utf-8")]))
        self.assertEqual(v.confidence, "low")
        self.assertIn("no proxy was identified", v.headline)
        self.assertIn("unconfirmed", v.why)
        self.assertNotIn("The edge is alive", v.why)

    def test_504_without_proxy_evidence_is_low(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(504))
        self.assertEqual(v.confidence, "low")
        self.assertIn("not a confirmed path", v.why)

    def test_504_503_429_404_401_500(self):
        for status, text in [(504, "Gateway timeout"), (503, "Service unavailable"), (429, "Rate limited"),
                             (404, "Not found"), (401, "Authentication required"), (500, "Server error")]:
            v = verdict(dns_ok(), tcp_ok(), tls_ok(), http_status(status))
            self.assertIn(text, v.headline, status)

    def test_http_timeout_mentions_earlier_edge(self):
        dns = res("dns", data={"cname_chain": [{"name": "a.com", "target": "x.cloudfront.net"}]})
        v = verdict(dns, tcp_ok(), tls_ok(), res("http", "TIMEOUT", data={"hops": [{"url": "u", "error": "TIMEOUT"}]}))
        self.assertEqual(v.confidence, "low")
        self.assertIn("cloudfront", v.why)

    def test_redirect_loop_shows_urls(self):
        hops = [{"url": "https://a.com/x", "status": 302}, {"url": "https://a.com/y", "status": 302}]
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), res("http", "REDIRECT_LOOP", data={"hops": hops}))
        self.assertIn("https://a.com/x -> https://a.com/y", v.why)

    def test_failure_on_a_redirect_target_is_labelled_as_such(self):
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), res("http", "CERT_EXPIRED",
                                                      data={"hops": [{"url": "u1", "status": 302},
                                                                     {"url": "u2", "error": "CERT_EXPIRED"}]}))
        self.assertIn("following a redirect", v.headline)

    def test_redirect_target_timeout_reset_and_empty_response_say_so(self):
        # C11: pehla hop 302 tha; TIMEOUT/RESET/EMPTY_RESPONSE us redirect target ka failure hai.
        for kind in ("TIMEOUT", "RESET", "EMPTY_RESPONSE"):
            with self.subTest(kind=kind):
                v = verdict(dns_ok(), tcp_ok(), tls_ok(), res("http", kind, data={"hops": [
                    {"url": "https://a.com/", "status": 302},
                    {"url": "https://b.com/", "error": kind}]}))
                self.assertIn("redirect target", v.headline.lower())
                self.assertIn("first hop answered", v.why.lower())

    def test_first_hop_failure_is_not_called_a_redirect_failure(self):
        # C11: hops mein ek hi entry hai -> pehla hop fail hua, "following a redirect" jhooth hoga.
        for kind in ("REFUSED", "UNREACHABLE", "HANDSHAKE_FAILED", "TIMEOUT", "RESET", "EMPTY_RESPONSE"):
            with self.subTest(kind=kind):
                v = verdict(dns_ok(), tcp_ok(), tls_ok(), res("http", kind, data={"hops": [
                    {"url": "https://a.com/", "error": kind}]}))
                self.assertNotIn("following a redirect", v.headline.lower())
                self.assertNotIn("redirect target", v.headline.lower())


class PassAndStrip(unittest.TestCase):
    def test_all_ok(self):
        http = res("http", data={"hops": [{"url": "u", "status": 301, "reason": "Moved"},
                                          {"url": "u2", "status": 200, "reason": "OK"}]})
        v = verdict(dns_ok(), tcp_ok(), tls_ok(), http)
        self.assertTrue(v.ok)
        self.assertIsNone(v.confidence)
        self.assertIn("200 OK", v.headline)
        self.assertIn("1 redirect", v.why)
        self.assertIn("TLS verified", v.why)
        self.assertEqual([s["state"] for s in v.strip], ["ok"] * 4)

    def test_plain_http_pass_does_not_claim_tls_was_verified(self):
        # http://github.com jaisa target: TLS skipped
        http = res("http", data={"hops": [{"url": "u", "status": 200, "reason": "OK"}]})
        v = verdict(dns_ok(), tcp_ok(), res("tls", data={"skipped": True}), http)
        self.assertTrue(v.ok)
        self.assertNotIn("TLS verified", v.why)
        self.assertIn("TLS skipped", v.why)

    def test_partial_run_does_not_claim_layers_that_did_not_run(self):
        v = verdict(dns_ok(), tcp_ok())
        self.assertNotIn("HTTP answered", v.why)
        self.assertIn("HTTP not run", v.why)

    def test_expiring_cert_warns_even_when_everything_passes(self):
        http = res("http", data={"hops": [{"url": "u", "status": 200, "reason": "OK"}]})
        v = verdict(dns_ok(), tcp_ok(), tls_ok(days=9), http)
        self.assertTrue(v.ok)
        self.assertTrue(any("expires in 9 days" in n for n in v.notes))

    def test_layer_warnings_become_notes(self):
        tcp = res("tcp", data={"port": 443, "attempts": [], "connected_ip": "1.2.3.4",
                               "warnings": ["works on some IPs only"]})
        v = verdict(dns_ok(), tcp)
        self.assertTrue(any("some IPs only" in n for n in v.notes))

    def test_skipped_layer_reason_comes_from_the_layer(self):
        # C3: IP target ka DNS "plain http, no TLS" nahi hai; layer ka apna reason dikhna chahiye.
        dns = res("dns", data={"skipped": True, "reason": "host is already an IP address, no DNS needed"})
        tls = res("tls", data={"skipped": True, "reason": "plain http: no TLS on this connection"})
        http = res("http", data={"hops": [{"url": "u", "status": 200, "reason": "OK"}]})
        v = verdict(dns, tcp_ok(), tls, http)
        self.assertTrue(v.ok)
        self.assertIn("DNS skipped: host is already an IP address", v.why)
        self.assertIn("TLS skipped: plain http", v.why)
        self.assertNotIn("DNS skipped (plain http", v.why)
        self.assertEqual(v.strip[0]["reason"], "host is already an IP address, no DNS needed")

    def test_strip_marks_failed_skipped_and_not_run(self):
        v = verdict(dns_ok(), tcp_fail("REFUSED"))
        self.assertEqual([(s["layer"], s["state"]) for s in v.strip],
                         [("dns", "ok"), ("tcp", "fail"), ("tls", "not run"), ("http", "not run")])
        self.assertEqual(v.strip[1]["code"], "REFUSED")
        skipped = verdict(dns_ok(), tcp_ok(), res("tls", data={"skipped": True}))
        self.assertEqual(skipped.strip[2]["state"], "skipped")


class PlatformCommandTests(unittest.TestCase):
    """C9: pip-installable tool, isliye next-step commands platform ke hisaab se honi chahiye."""

    def checks(self, results, platform):
        with mock.patch("traceract.verdict.sys.platform", platform):
            return " | ".join(verdict(*results).next_checks)

    def test_windows_uses_powershell_tracert_and_curl_exe(self):
        dns = self.checks([res("dns", "NXDOMAIN")], "win32")
        self.assertIn("Resolve-DnsName a.com", dns)
        self.assertNotIn("dig ", dns)
        tcp = self.checks([dns_ok(), tcp_fail("TIMEOUT")], "win32")
        self.assertIn("tracert <ip>", tcp)
        http = self.checks([dns_ok(), tcp_ok(), tls_ok(), res("http", "TIMEOUT", data={"hops": [
            {"url": "https://a.com/", "error": "TIMEOUT"}]})], "win32")
        self.assertIn("curl.exe -v", http)

    def test_posix_uses_dig_traceroute_and_curl(self):
        dns = self.checks([res("dns", "NXDOMAIN")], "linux")
        self.assertIn("dig a.com @8.8.8.8", dns)
        self.assertNotIn("Resolve-DnsName", dns)
        tcp = self.checks([dns_ok(), tcp_fail("TIMEOUT")], "linux")
        self.assertIn("traceroute <ip>", tcp)
        self.assertNotIn("tracert", tcp)
        http = self.checks([dns_ok(), tcp_ok(), tls_ok(), res("http", "TIMEOUT", data={"hops": [
            {"url": "https://a.com/", "error": "TIMEOUT"}]})], "linux")
        self.assertIn("curl -v", http)
        self.assertNotIn("curl.exe", http)

    def test_posix_servfail_and_nodata_never_mention_windows_commands(self):
        # dig +trace pehle "(WSL)" ke saath Windows-only tha; ab POSIX pe saaf dig.
        servfail = self.checks([res("dns", "SERVFAIL")], "darwin")
        self.assertIn("dig +trace a.com", servfail)
        self.assertNotIn("WSL", servfail)
        self.assertNotIn("Resolve-DnsName", servfail)
        nodata = self.checks([res("dns", "NODATA")], "darwin")
        self.assertIn("dig <host> ANY CNAME MX", nodata)
        self.assertNotIn("Resolve-DnsName", nodata)

    def test_windows_servfail_also_walks_the_delegation(self):
        servfail = self.checks([res("dns", "SERVFAIL")], "win32")
        self.assertIn("Resolve-DnsName a.com -Type NS", servfail)
        self.assertNotIn("dig ", servfail)


class BadCafileVerdictTests(unittest.TestCase):
    """C1: galat --cafile ek input problem hai, site ke certificate ka verdict nahi."""

    def test_tls_and_http_call_it_an_input_problem(self):
        for layer in ("tls", "http"):
            with self.subTest(layer=layer):
                v = build_verdict([res(layer, "BAD_CAFILE", data={"hops": [], "cert": {}, "ip": "1.2.3.4"})],
                                  [], parse_target("https://a.com"))
                self.assertIn("--cafile", v.headline)
                self.assertIn("input problem", v.why)
                self.assertEqual(v.confidence, "high")
                self.assertTrue(any("--cafile" in c for c in v.next_checks))


class Coverage(unittest.TestCase):
    """Har error code jo koi layer bana sakti hai, uska apna verdict hona chahiye (generic fallback nahi)."""
    KINDS = {
        "dns": ["NXDOMAIN", "SERVFAIL", "TIMEOUT", "NODATA", "NO_RESOLVER"],
        "tcp": ["REFUSED", "TIMEOUT", "UNREACHABLE", "MIXED", "NO_ADDRESS"],
        "tls": ["CERT_EXPIRED", "CERT_NOT_YET_VALID", "HOSTNAME_MISMATCH", "SELF_SIGNED", "SELF_SIGNED_IN_CHAIN",
                "UNTRUSTED_ISSUER", "CERT_REVOKED", "HANDSHAKE_FAILED", "RESET", "TIMEOUT", "VERIFY_INCONCLUSIVE",
                "BAD_CAFILE", "NO_CONNECTION"],
        "http": ["HTTP_403", "HTTP_404", "HTTP_502", "HTTP_418", "TIMEOUT", "RESET", "EMPTY_RESPONSE",
                 "BAD_RESPONSE", "REDIRECT_LOOP", "TOO_MANY_REDIRECTS", "DNS_FAIL", "REFUSED", "BAD_REDIRECT",
                 "UNFOLLOWED_REDIRECT", "BAD_CAFILE"],
    }
    NO_CHECKS_OK = {"NO_ADDRESS", "NO_CONNECTION"}

    def test_every_known_kind_has_a_specific_verdict(self):
        for layer, kinds in self.KINDS.items():
            for kind in kinds:
                r = res(layer, kind, data={"attempts": [], "hops": [], "cert": {}})
                v = build_verdict([r], [], parse_target("https://a.com"))
                self.assertFalse(v.headline.startswith(GENERIC), f"{layer}/{kind}: generic headline {v.headline!r}")
                self.assertIn(v.confidence, ("high", "medium", "low"))
                self.assertTrue(v.why, f"{layer}/{kind}: empty why")
                if kind not in self.NO_CHECKS_OK:
                    self.assertTrue(v.next_checks, f"{layer}/{kind}: no next step")

    def test_unknown_kind_is_a_low_confidence_generic_not_a_crash(self):
        for layer in ("dns", "tcp", "tls", "http"):
            v = build_verdict([res(layer, "SOMETHING_NEW")], [], None)
            self.assertEqual(v.confidence, "low", layer)
            self.assertIn("SOMETHING_NEW", v.headline)


class CFHandler(Handler):
    def do_GET(self):
        if self.path == "/cfblock":
            self._send(403, b"<html><title>Attention Required! | Cloudflare</title></html>",
                       [("Content-Type", "text/html"), ("Server", "cloudflare"), ("CF-RAY", "abc-BOM")])
        elif self.path == "/edge403":
            self._send(403, b"forbidden", [("Content-Type", "text/plain"), ("Server", "cloudflare"), ("CF-RAY", "abc-BOM")])
        elif self.path == "/gw502":
            self._send(502, b"bad", [("Content-Type", "text/plain"), ("Via", "1.1 abc.cloudfront.net (CloudFront)"),
                                     ("X-Amz-Cf-Id", "xyz")])
        else:
            super().do_GET()


class BadRedirectVerdictTests(unittest.TestCase):
    """B1/C2: follow na hone wala redirect ek asli failure hai, "ALL GOOD" nahi.

    Server-controlled Location kabhi crash nahi karna chahiye, aur user ko offending URL + next step milna chahiye.
    """

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.srv.daemon_threads = True
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def verdict_for(self, path):
        t = parse_target(f"http://127.0.0.1:{self.port}{path}")
        prior = [LayerResult(layer="tcp", ok=True, data={"connected_ip": "127.0.0.1"})]
        h = http_layer.run(t, 5, prior=prior)
        results = [dns_ok(), tcp_ok(), res("tls", data={"skipped": True}), h]
        return h, build_verdict(results, detect(results), t)

    def assert_bad_redirect_verdict(self, path, offending):
        h, v = self.verdict_for(path)
        self.assertEqual(h.error_kind, "BAD_REDIRECT")
        self.assertFalse(v.ok)
        self.assertEqual(v.code, "BAD_REDIRECT")
        self.assertEqual(v.failed_layer, "http")
        self.assertIn("redirect", v.headline.lower())
        self.assertNotIn("ALL GOOD", v.headline.upper())
        self.assertIn(offending, v.why)                 # offending URL verdict mein dikhe
        self.assertTrue(v.next_checks)                  # next step offer ho
        self.assertEqual(v.confidence, "high")
        return v

    def test_bad_port_gets_a_verdict(self):
        self.assert_bad_redirect_verdict("/r-badport", "example.com:99999")

    def test_malformed_ipv6_gets_a_verdict(self):
        self.assert_bad_redirect_verdict("/r-badipv6", "http://[::1")

    def test_missing_location_gets_a_verdict(self):
        self.assert_bad_redirect_verdict("/r-noloc", "/r-noloc")

    def test_unsupported_scheme_gets_a_verdict(self):
        self.assert_bad_redirect_verdict("/r-ftp", "ftp://example.com/file")

    def test_next_step_mentions_location_header(self):
        v = self.assert_bad_redirect_verdict("/r-badport", "example.com:99999")
        joined = " ".join(v.next_checks).lower()
        self.assertIn("location", joined)

    def test_3xx_that_is_not_followed_gets_a_verdict(self):
        # C2: 300/304 bhi "ALL GOOD" nahi ho sakte.
        for path, status in (("/r-300", "300"), ("/r-304", "304")):
            h, v = self.verdict_for(path)
            self.assertEqual(h.error_kind, "UNFOLLOWED_REDIRECT", path)
            self.assertFalse(v.ok, path)
            self.assertEqual(v.code, "UNFOLLOWED_REDIRECT", path)
            self.assertIn("redirect", v.headline.lower(), path)
            self.assertIn(status, v.why, path)
            self.assertEqual(v.confidence, "medium", path)
            self.assertTrue(v.next_checks, path)


class EndToEnd(unittest.TestCase):
    """Asli http_layer + detect + verdict, local server pe (internet nahi chahiye)."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), CFHandler)
        cls.srv.daemon_threads = True
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def run_chain(self, path):
        t = parse_target(f"http://127.0.0.1:{self.port}{path}")
        prior = [LayerResult(layer="tcp", ok=True, data={"connected_ip": "127.0.0.1"})]
        http = http_layer.run(t, 5, prior=prior)
        results = [dns_ok(), tcp_ok(), res("tls", data={"skipped": True}), http]
        return build_verdict(results, detect(results), t)

    def test_cloudflare_block_page_end_to_end(self):
        v = self.run_chain("/cfblock")
        self.assertEqual((v.code, v.confidence), ("HTTP_403", "medium"))
        self.assertIn("Blocked by cloudflare", v.headline)

    def test_edge_403_without_block_page_stays_low(self):
        v = self.run_chain("/edge403")
        self.assertEqual(v.confidence, "low")

    def test_502_via_cloudfront_end_to_end(self):
        v = self.run_chain("/gw502")
        self.assertIn("cloudfront", v.headline)

    def test_healthy_page_passes(self):
        v = self.run_chain("/")
        self.assertTrue(v.ok)
        self.assertEqual(v.strip[2]["state"], "skipped")


if __name__ == "__main__":
    unittest.main()
