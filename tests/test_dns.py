"""DNS layer ke tests -- network ke bina. Fake resolver se har failure case simulate karte hain."""
import time
import unittest

import dns.exception
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from traceract.layers import dns_layer
from traceract.target import parse_target


def answer(qname, rdtype, *rr_lines):
    """Asli dnspython Answer object banata hai (jaise resolver deta)."""
    text = (
        "id 1\nopcode QUERY\nrcode NOERROR\nflags QR RD RA\n"
        f";QUESTION\n{qname}. IN {rdtype}\n;ANSWER\n" + "\n".join(rr_lines) + "\n;AUTHORITY\n;ADDITIONAL\n"
    )
    msg = dns.message.from_text(text)
    return dns.resolver.Answer(
        dns.name.from_text(qname), dns.rdatatype.from_text(rdtype), dns.rdataclass.IN, msg
    )


class FakeResolver:
    nameservers = ["9.9.9.9"]

    def __init__(self, table):
        self.table = table
        self.calls = []

    def resolve(self, name, rdtype="A", **kwargs):
        key = (str(name).rstrip(".").lower(), rdtype)
        self.calls.append(key)
        result = self.table.get(key, dns.resolver.NXDOMAIN())
        if isinstance(result, Exception):
            raise result
        return result


class DnsLayerTests(unittest.TestCase):
    def run_dns(self, host, table):
        return dns_layer.run(parse_target(host), resolver=FakeResolver(table))

    def test_simple_ipv4_with_ns(self):
        r = self.run_dns("example.com", {
            ("example.com", "A"): answer("example.com", "A", "example.com. 300 IN A 93.184.216.34"),
            ("example.com", "AAAA"): dns.resolver.NoAnswer(),
            ("example.com", "NS"): answer("example.com", "NS", "example.com. 300 IN NS ada.ns.cloudflare.com."),
        })
        self.assertTrue(r.ok)
        self.assertEqual(r.data["addresses"], [{"ip": "93.184.216.34", "family": "IPv4"}])
        self.assertEqual(r.data["zone"], "example.com")
        self.assertEqual(r.data["nameservers"], ["ada.ns.cloudflare.com"])
        self.assertEqual(r.data["warnings"], [])  # IPv6 na hona normal hai

    def test_cname_chain_and_ns_walk_up(self):
        r = self.run_dns("www.example.com", {
            ("www.example.com", "A"): answer(
                "www.example.com", "A",
                "www.example.com. 300 IN CNAME example.cdn.net.",
                "example.cdn.net. 60 IN A 1.2.3.4",
            ),
            ("www.example.com", "AAAA"): dns.resolver.NoAnswer(),
            ("www.example.com", "NS"): dns.resolver.NoAnswer(),   # apex nahi hai
            ("example.com", "NS"): answer("example.com", "NS", "example.com. 300 IN NS ns1.example.com."),
        })
        self.assertTrue(r.ok)
        self.assertEqual(r.data["cname_chain"], [{"name": "www.example.com", "target": "example.cdn.net"}])
        self.assertEqual(r.data["canonical_name"], "example.cdn.net")
        self.assertEqual(r.data["zone"], "example.com")

    def test_ns_through_cname_is_not_the_hosts_own_zone(self):
        # www.example.com ek CNAME hai: uska NS-query resolver ko example.com ke NS laata hai (CNAME follow).
        # Tool ko zone "www.example.com" nahi, "example.com" dikhana chahiye.
        r = self.run_dns("www.example.com", {
            ("www.example.com", "A"): answer("www.example.com", "A", "www.example.com. 300 IN A 1.2.3.4"),
            ("www.example.com", "AAAA"): dns.resolver.NoAnswer(),
            ("www.example.com", "NS"): answer("example.com", "NS", "example.com. 300 IN NS ns1.example.com."),
            ("example.com", "NS"): answer("example.com", "NS", "example.com. 300 IN NS ns1.example.com."),
        })
        self.assertEqual(r.data["zone"], "example.com")

    def test_nxdomain(self):
        resolver = FakeResolver({("nope.example", "A"): dns.resolver.NXDOMAIN()})
        r = dns_layer.run(parse_target("nope.example"), resolver=resolver)
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "NXDOMAIN")
        self.assertNotIn(("nope.example", "AAAA"), resolver.calls)  # AAAA pe time waste nahi

    def test_timeout(self):
        resolver = FakeResolver({("slow.example", "A"): dns.exception.Timeout()})
        r = dns_layer.run(parse_target("slow.example"), resolver=resolver)
        self.assertEqual(r.error_kind, "TIMEOUT")
        self.assertNotIn(("slow.example", "AAAA"), resolver.calls)

    def test_servfail(self):
        r = self.run_dns("broken.example", {
            ("broken.example", "A"): dns.resolver.NoNameservers(),
            ("broken.example", "AAAA"): dns.resolver.NoNameservers(),
        })
        self.assertEqual(r.error_kind, "SERVFAIL")

    def test_nodata_when_no_records_of_any_type(self):
        r = self.run_dns("empty.example", {
            ("empty.example", "A"): dns.resolver.NoAnswer(),
            ("empty.example", "AAAA"): dns.resolver.NoAnswer(),
        })
        self.assertEqual(r.error_kind, "NODATA")

    def test_partial_failure_warns_but_succeeds(self):
        r = self.run_dns("half.example", {
            ("half.example", "A"): dns.resolver.NoNameservers(),
            ("half.example", "AAAA"): answer("half.example", "AAAA", "half.example. 60 IN AAAA 2001:db8::1"),
        })
        self.assertTrue(r.ok)
        self.assertEqual(r.data["addresses"], [{"ip": "2001:db8::1", "family": "IPv6"}])
        self.assertEqual(len(r.data["warnings"]), 1)

    def test_ip_literal_skips_dns(self):
        resolver = FakeResolver({})
        r = dns_layer.run(parse_target("http://127.0.0.1:3000"), resolver=resolver)
        self.assertTrue(r.ok)
        self.assertTrue(r.data["skipped"])
        self.assertEqual(resolver.calls, [])


class SlowNsResolver:
    """NS queries ko slow banata hai, aur `lifetime` ko asli resolver ki tarah honour karta hai.

    A/AAAA turant jawab dete hain (sirf NS walk slow hai). Agar diya gaya lifetime sleep se chhota
    hai to query usi lifetime pe Timeout ho jaati hai -- bilkul dnspython jaisa.
    """

    nameservers = ["9.9.9.9"]

    def __init__(self, ns_sleep: float, ns_answers: dict | None = None):
        self.ns_sleep = ns_sleep
        self.ns_answers = ns_answers or {}
        self.calls: list[tuple[str, str, float | None]] = []

    def resolve(self, name, rdtype="A", lifetime=None, **kwargs):
        owner = str(name).rstrip(".").lower()
        self.calls.append((owner, rdtype, lifetime))
        if rdtype == "NS":
            budget = self.ns_sleep if lifetime is None else min(self.ns_sleep, lifetime)
            time.sleep(budget)
            if lifetime is not None and lifetime < self.ns_sleep:
                raise dns.exception.Timeout()
            if owner not in self.ns_answers:
                raise dns.resolver.NoAnswer()      # apex nahi mila -> walk upar chadhta rahe
            return self.ns_answers[owner]
        return answer(owner, rdtype, f"{owner}. 60 IN A 1.2.3.4")


class TimingTests(unittest.TestCase):
    """B5: duration_ms layer ki asli wall time hai, aur NS walk layer ke budget ke andar rehta hai."""

    def test_duration_is_wall_time_and_includes_the_ns_walk(self):
        resolver = SlowNsResolver(0.08, {
            "example.com": answer("example.com", "NS", "example.com. 60 IN NS ns1.example.com.")})
        t0 = time.perf_counter()
        r = dns_layer.run(parse_target("example.com"), resolver=resolver)
        wall = (time.perf_counter() - t0) * 1000
        self.assertTrue(r.ok)
        self.assertGreaterEqual(r.duration_ms, 60, "NS walk duration se bahar reh gaya")
        self.assertLessEqual(abs(r.duration_ms - wall), 80)
        self.assertGreaterEqual(r.data["ns_ms"], 60)

    def test_ns_walk_is_bounded_by_the_layer_budget(self):
        resolver = SlowNsResolver(0.25)
        t0 = time.perf_counter()
        r = dns_layer.run(parse_target("a.b.c.d.example.com"), timeout=0.3, resolver=resolver)
        wall = (time.perf_counter() - t0) * 1000
        ns_calls = [c for c in resolver.calls if c[1] == "NS"]
        self.assertTrue(r.ok)                                  # A/AAAA mil gaye; NS best-effort hai
        self.assertGreaterEqual(len(ns_calls), 1)
        self.assertLessEqual(len(ns_calls), 3, f"NS walk budget ke andar nahi ruka: {len(ns_calls)} queries")
        self.assertTrue(all(lifetime and lifetime > 0 for _, _, lifetime in ns_calls))
        self.assertLess(wall, 650, f"NS walk ne layer budget cross kiya: {wall:.0f} ms")
        self.assertGreaterEqual(r.duration_ms, 250)
        self.assertLessEqual(abs(r.duration_ms - wall), 80)

    def test_duration_is_wall_time_on_failure_too(self):
        class SlowTimeout(FakeResolver):
            def resolve(self, name, rdtype="A", **kwargs):
                time.sleep(0.05)
                raise dns.exception.Timeout()

        t0 = time.perf_counter()
        r = dns_layer.run(parse_target("slow.example"), resolver=SlowTimeout({}))
        wall = (time.perf_counter() - t0) * 1000
        self.assertEqual(r.error_kind, "TIMEOUT")
        self.assertGreaterEqual(r.duration_ms, 40)
        self.assertLessEqual(abs(r.duration_ms - wall), 80)


if __name__ == "__main__":
    unittest.main()
