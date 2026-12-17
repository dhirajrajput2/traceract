"""TCP layer ke tests: localhost pe asli sockets, internet ki zaroorat nahi."""
import errno
import socket
import time
import unittest
from unittest import mock

from traceract.layers import tcp_layer
from traceract.models import LayerResult
from traceract.target import parse_target


def dns_with(*ips):
    return LayerResult(layer="dns", ok=True, data={"addresses": [{"family": "A", "ip": ip} for ip in ips]})


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    return port


class TcpTests(unittest.TestCase):
    def test_connected(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        t = parse_target(f"http://127.0.0.1:{srv.getsockname()[1]}")
        r = tcp_layer.run(t, 5, prior=[dns_with("127.0.0.1")])
        srv.close()
        self.assertTrue(r.ok)
        self.assertEqual(r.data["connected_ip"], "127.0.0.1")

    def test_refused(self):
        t = parse_target(f"http://127.0.0.1:{free_port()}")
        r = tcp_layer.run(t, 5, prior=[dns_with("127.0.0.1")])
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "REFUSED")

    def test_one_ip_ok_other_fails_gives_warning(self):
        # 127.0.0.2 har OS pe loopback nahi hai (macOS pe timeout ho sakta hai); pehla failure mock karo.
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        t = parse_target(f"http://127.0.0.1:{srv.getsockname()[1]}")
        real = tcp_layer.connect_one

        def first_fails(ip, port, timeout):
            if ip == "127.0.0.2":
                return {"ip": ip, "ok": False, "ms": 0.1, "kind": "REFUSED",
                        "message": "RST received: host is reachable but nothing listens on this port"}
            return real(ip, port, timeout)

        with mock.patch.object(tcp_layer, "connect_one", first_fails):
            r = tcp_layer.run(t, 5, prior=[dns_with("127.0.0.2", "127.0.0.1")])
        srv.close()
        self.assertTrue(r.ok)
        self.assertEqual(r.data["connected_ip"], "127.0.0.1")
        self.assertEqual(len(r.data["warnings"]), 1)

    def test_headline_time_is_wall_time_and_stops_after_the_first_success(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
        t = parse_target(f"http://127.0.0.1:{srv.getsockname()[1]}")
        t0 = time.perf_counter()
        r = tcp_layer.run(t, 5, prior=[dns_with("127.0.0.1", "127.0.0.1", "127.0.0.1")])
        wall = (time.perf_counter() - t0) * 1000
        srv.close()
        self.assertEqual(len(r.data["attempts"]), 1)                 # B5: pehli success ke baad ruk gaya
        self.assertEqual(r.data["untried"], ["127.0.0.1", "127.0.0.1"])
        self.assertEqual(r.data["attempts"][0]["ip"], "127.0.0.1")
        self.assertGreaterEqual(r.duration_ms, r.data["attempts"][0]["ms"])   # wall time, connect se chhota nahi
        self.assertLessEqual(abs(r.duration_ms - wall), 80)

    def test_per_address_attempts_share_the_layer_budget(self):
        # 4 addresses, har connect apna poora timeout khaata hai: bina deadline 4x timeout lagta.
        def fake_connect(ip, port, timeout):
            time.sleep(timeout)
            return {"ip": ip, "ok": False, "ms": round(timeout * 1000, 2), "kind": "TIMEOUT", "message": "no reply"}

        with mock.patch.object(tcp_layer, "connect_one", fake_connect):
            t0 = time.perf_counter()
            r = tcp_layer.run(parse_target("http://example.com:81"), 0.2,
                              prior=[dns_with("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")])
            wall = (time.perf_counter() - t0) * 1000
        self.assertFalse(r.ok)
        self.assertEqual(r.error_kind, "TIMEOUT")
        self.assertLess(wall, 450, f"TCP ne layer budget cross kiya: {wall:.0f} ms")
        self.assertLessEqual(len(r.data["attempts"]), 2)
        self.assertTrue(r.data["untried"], "budget khatam hone pe baaki IPs untried hone chahiye")
        self.assertGreaterEqual(r.duration_ms, 190)
        self.assertLessEqual(abs(r.duration_ms - wall), 80)

    def test_one_dead_address_completes_near_the_budget_not_a_multiple_of_it(self):
        # B5 acceptance: 4 addresses, pehla dead (poora timeout), doosra live -> ~1x timeout, 4x nahi.
        calls = []

        def fake_connect(ip, port, timeout):
            calls.append(ip)
            if ip == "192.0.2.1":
                time.sleep(min(timeout, 0.2))
                return {"ip": ip, "ok": False, "ms": 200.0, "kind": "TIMEOUT", "message": "no reply"}
            return {"ip": ip, "ok": True, "ms": 1.0, "kind": None, "message": None}

        with mock.patch.object(tcp_layer, "connect_one", fake_connect):
            t0 = time.perf_counter()
            r = tcp_layer.run(parse_target("http://example.com:443"), 0.5,
                              prior=[dns_with("192.0.2.1", "127.0.0.1", "192.0.2.2", "192.0.2.3")])
            wall = (time.perf_counter() - t0) * 1000
        self.assertTrue(r.ok)
        self.assertEqual(calls, ["192.0.2.1", "127.0.0.1"])   # success ke baad teesra/chauta try nahi
        self.assertEqual(r.data["untried"], ["192.0.2.2", "192.0.2.3"])
        self.assertLess(wall, 400, f"ek dead address ne timeout ko multiply kiya: {wall:.0f} ms")
        self.assertLessEqual(abs(r.duration_ms - wall), 80)

    def test_socket_address_converts_ipv4_mapped_and_keeps_scoped_ipv6(self):
        # C8: Windows pe AF_INET6 + ::ffff:127.0.0.1 => WinError 10049; IPv4 bana ke connect karo.
        self.assertEqual(tcp_layer.socket_address("127.0.0.1"), (socket.AF_INET, "127.0.0.1"))
        self.assertEqual(tcp_layer.socket_address("::1"), (socket.AF_INET6, "::1"))
        self.assertEqual(tcp_layer.socket_address("::ffff:127.0.0.1"), (socket.AF_INET, "127.0.0.1"))
        self.assertEqual(tcp_layer.socket_address("fe80::1%eth0"), (socket.AF_INET6, "fe80::1%eth0"))

    def test_ipv4_mapped_address_connects_to_the_ipv4_listener(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        t = parse_target(f"http://[::ffff:127.0.0.1]:{srv.getsockname()[1]}/")
        try:
            r = tcp_layer.run(t, 5, prior=[dns_with("::ffff:127.0.0.1")])
        finally:
            srv.close()
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.data["connected_ip"], "::ffff:127.0.0.1")

    def test_is_ip_literal(self):
        for value in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "fe80::1%eth0"):
            self.assertTrue(tcp_layer.is_ip_literal(value), value)
        for value in ("example.com", "127.0.0.1.example", ""):
            self.assertFalse(tcp_layer.is_ip_literal(value), value)

    def test_no_dns_result(self):
        r = tcp_layer.run(parse_target("example.com"), 2, prior=[])
        self.assertEqual(r.error_kind, "NO_ADDRESS")

    def test_classify(self):
        self.assertEqual(tcp_layer.classify(socket.timeout())[0], "TIMEOUT")
        self.assertEqual(tcp_layer.classify(ConnectionRefusedError())[0], "REFUSED")
        self.assertEqual(tcp_layer.classify(OSError(errno.EHOSTUNREACH, "No route to host"))[0], "UNREACHABLE")
        self.assertEqual(tcp_layer.classify(ValueError("x"))[0], "ERROR")


if __name__ == "__main__":
    unittest.main()
