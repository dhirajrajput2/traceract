"""TCP layer ke tests: localhost pe asli sockets, internet ki zaroorat nahi."""
import errno
import socket
import unittest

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
        # Linux pe 127.0.0.2 bhi loopback hai: server sirf 127.0.0.1 pe bind hai -> .2 REFUSED
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        t = parse_target(f"http://127.0.0.1:{srv.getsockname()[1]}")
        r = tcp_layer.run(t, 5, prior=[dns_with("127.0.0.2", "127.0.0.1")])
        srv.close()
        self.assertTrue(r.ok)
        self.assertEqual(r.data["connected_ip"], "127.0.0.1")
        self.assertEqual(len(r.data["warnings"]), 1)

    def test_headline_time_is_until_first_connect_not_total_of_all_ips(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
        t = parse_target(f"http://127.0.0.1:{srv.getsockname()[1]}")
        r = tcp_layer.run(t, 5, prior=[dns_with("127.0.0.1", "127.0.0.1", "127.0.0.1")])
        srv.close()
        self.assertEqual(len(r.data["attempts"]), 3)                 # saare IPs abhi bhi try hote hain
        self.assertEqual(r.duration_ms, r.data["attempts"][0]["ms"])  # headline = pehla successful connect
        self.assertGreaterEqual(r.data["total_all_ips_ms"], r.duration_ms)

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
