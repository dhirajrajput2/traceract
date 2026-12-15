"""Simple output + live animation ke tests. Animation ke liye fake clock, taaki frames deterministic hon."""
import contextlib
import io
import json
import os
import re
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import yaml
from rich.console import Console

from traceract import cli, ui
from traceract.detect import engine
from traceract.models import Evidence, LayerResult
from traceract.pipeline import run_pipeline
from traceract.target import parse_target

T = parse_target("https://www.example.com/path")


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def res(layer, ok=True, ms=12.0, data=None, error=None, kind=None):
    return LayerResult(layer=layer, ok=ok, duration_ms=ms, data=data or {}, error=error, error_kind=kind)


def plain(renderable, width=110):
    out = io.StringIO()
    Console(file=out, width=width, force_terminal=False, color_system=None).print(renderable)
    return out.getvalue()


# ---------------------------------------------------------------- pure helpers
class HelperTests(unittest.TestCase):
    def test_fmt_time(self):
        self.assertEqual([ui.fmt_time(x) for x in (0.4, 14, 999, 1500)], ["0.4 ms", "14 ms", "999 ms", "1.5 s"])

    def test_first_sentence_keeps_the_point_and_caps_length(self):
        self.assertEqual(ui.first_sentence("No reply. Firewall maybe. Other."), "No reply.")
        self.assertTrue(ui.first_sentence("x" * 500).endswith("..."))
        self.assertEqual(ui.first_sentence(""), "")

    def test_doing_now_names_the_host(self):
        self.assertIn("www.example.com", ui.doing_now("dns", T))
        self.assertIn("www.example.com", ui.doing_now("tls", T))
        self.assertIn("/path", ui.doing_now("http", T))

    def test_explain_each_layer_in_plain_english(self):
        dns = res("dns", data={"addresses": [{"ip": "1.2.3.4"}, {"ip": "5.6.7.8"}, {"ip": "9.9.9.9"}],
                               "cname_chain": [{"name": "a", "target": "b.cdn.net"}], "canonical_name": "b.cdn.net"})
        self.assertEqual(ui.explain_layer(dns, T),
                         "3 addresses found (1.2.3.4 and 2 more); www.example.com is an alias of b.cdn.net")
        tcp = res("tcp", data={"connected_ip": "1.2.3.4", "port": 443,
                               "attempts": [{"ip": "1.2.3.4", "ok": True}, {"ip": "5.6.7.8", "ok": False}]})
        self.assertEqual(ui.explain_layer(tcp, T), "connected to 1.2.3.4:443 (1 of 2 addresses reachable)")
        tls = res("tls", data={"tls_version": "TLSv1.3",
                               "cert": {"subject_cn": "example.com", "issuer_org": "Let's Encrypt", "days_left": 62}})
        self.assertEqual(ui.explain_layer(tls, T), "TLSv1.3, certificate for example.com from Let's Encrypt, 62 days left")
        http = res("http", data={"hops": [{"status": 301, "reason": "Moved"}, {"status": 200, "reason": "OK"}],
                                 "final_url": "https://www.example.com/"})
        self.assertEqual(ui.explain_layer(http, T), "301 -> 200 OK  at https://www.example.com/")

    def test_skipped_and_failed_layers(self):
        self.assertIn("no lookup needed", ui.explain_layer(res("dns", data={"skipped": True}), T))
        self.assertIn("nothing is encrypted", ui.explain_layer(res("tls", data={"skipped": True}), T))
        bad = res("tcp", ok=False, error="TIMEOUT: no reply", kind="TIMEOUT")
        self.assertEqual(ui.explain_layer(bad, T), "TIMEOUT: no reply")

    def test_in_front_rows_use_words_and_flag_unverified_rules(self):
        ev = [Evidence("cloudflare", "cdn", "http", "header cf-ray", "high", "x-BOM", "", "live"),
              Evidence("cloudflare", "waf", "http", "cookie __cf_bm", "medium", "(hidden)", "", "live"),
              Evidence("sucuri", "waf", "http", "header x-sucuri-id", "high", "123", "", "docs"),
              Evidence("firewall", "firewall", "tcp", "TCP failure", "low", "TIMEOUT", "guess", "docs")]
        rows = {r["component"]: r for r in ui.in_front_rows(ev)}
        self.assertEqual(rows["cloudflare"]["sure"], "sure")
        self.assertEqual(rows["cloudflare"]["what"], "CDN, web firewall (likely)")      # waf sirf medium evidence se
        self.assertFalse(rows["cloudflare"]["unverified"])
        self.assertTrue(rows["sucuri"]["unverified"])             # docs-only rule pe tag
        self.assertEqual(rows["firewall"]["sure"], "guess")
        self.assertEqual([r["component"] for r in ui.in_front_rows(ev)][-1], "firewall")   # low sabse neeche

    def test_every_role_and_confidence_used_by_signatures_has_a_plain_word(self):
        roles = set()

        def walk(node):
            if isinstance(node, dict):
                if "role" in node:
                    roles.add(node["role"])
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        for f in engine.SIGNATURE_DIR.glob("*.yaml"):
            walk(yaml.safe_load(f.read_text(encoding="utf-8")))
        self.assertTrue(roles)
        self.assertEqual(roles - set(ui.ROLE_WORDS), set())
        self.assertEqual(set(ui.CONF_WORDS), {"high", "medium", "low"})


# ---------------------------------------------------------------- the moving packet
class TrackTests(unittest.TestCase):
    def track(self, states, phase=0.0, g=ui.UNICODE):
        return ui.track_text(states, phase, g).plain

    def test_all_pending_has_no_packet(self):
        s = self.track({})
        self.assertNotIn("●", s)
        self.assertNotIn("─", s)

    def test_packet_moves_while_a_layer_is_running(self):
        a = self.track({"dns": "running"}, phase=0.0)
        b = self.track({"dns": "running"}, phase=0.3)
        self.assertEqual(a.count("●"), 1)
        self.assertNotEqual(a, b)                                  # frame badla = packet aage badha

    def test_packet_is_in_the_segment_of_the_running_layer(self):
        s = self.track({"dns": "ok", "tcp": "running"}, phase=0.0)
        self.assertLess(s.index("DNS"), s.index("●"))
        self.assertLess(s.index("●"), s.index("TCP"))             # DNS -> TCP ke beech

    def test_finished_journey_is_fully_drawn(self):
        s = self.track({n: "ok" for n in ui.LAYERS})
        self.assertNotIn("·", s)
        self.assertNotIn("●", s)

    def test_failure_marks_the_broken_segment_and_leaves_the_rest_pending(self):
        s = self.track({"dns": "ok", "tcp": "fail"})
        self.assertEqual(s.count("X"), 1)
        self.assertLess(s.index("DNS"), s.index("X"))
        self.assertLess(s.index("X"), s.index("TCP"))
        self.assertGreater(s.count("·"), 0)                        # aage ka raasta pending

    def test_ascii_mode_is_pure_ascii(self):
        s = self.track({"dns": "ok", "tcp": "running", "tls": "fail"}, g=ui.ASCII)
        self.assertTrue(s.isascii())

    def test_glyph_choice(self):
        c = Console(file=io.StringIO())
        c.legacy_windows = False        # rich ye khud detect karta hai (piped Windows run mein True aata hai): test ko environment pe nirbhar nahi chhodte
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TRACERACT_ASCII", None)
            self.assertIs(ui.glyphs_for(c), ui.UNICODE)
            c.legacy_windows = True                                    # purana Windows console
            self.assertIs(ui.glyphs_for(c), ui.ASCII)
            c.legacy_windows = False
        with mock.patch.dict(os.environ, {"TRACERACT_ASCII": "1"}):
            self.assertIs(ui.glyphs_for(c), ui.ASCII)


# ---------------------------------------------------------------- the live view (fake clock)
class LiveTraceTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.trace = ui.LiveTrace(T, ui.UNICODE, clock=self.clock)

    def test_running_row_shows_spinner_timer_and_what_is_happening(self):
        self.trace.finish(res("dns", ms=14))
        self.clock.t += 1.0
        self.trace.start("tcp")
        self.clock.t += 0.6
        s = plain(self.trace)
        self.assertRegex(s, r"TCP\s+\S \.\.\.\s+600 ms\s+opening a connection to port 443")
        self.assertRegex(s, r"DNS\s+OK\s+14 ms")
        self.assertRegex(s, r"HTTP\s+waiting")

    def test_spinner_and_packet_change_between_frames(self):
        self.trace.start("dns")
        a = plain(self.trace)
        self.clock.t += 0.1
        b = plain(self.trace)
        self.assertNotEqual(a, b)

    def test_failure_row_and_not_run_after_finalize(self):
        self.trace.finish(res("dns"))
        self.trace.finish(res("tcp", ok=False, error="TIMEOUT: no reply", kind="TIMEOUT"))
        self.clock.t += 2.0
        self.trace.finalize()
        s = plain(self.trace)
        self.assertRegex(s, r"TCP\s+FAIL\s+12 ms\s+TIMEOUT: no reply")
        self.assertRegex(s, r"TLS\s+not run")
        self.assertIn("2.0 s", s.splitlines()[0])

    def test_timer_stops_after_finalize(self):
        self.trace.finalize()
        first = plain(self.trace).splitlines()[0]
        self.clock.t += 50
        self.assertEqual(first, plain(self.trace).splitlines()[0])

    def test_skipped_layer_is_shown_as_skip(self):
        self.trace.finish(res("dns", data={"skipped": True}))
        self.assertRegex(plain(self.trace), r"DNS\s+SKIP")


# ---------------------------------------------------------------- pipeline callbacks
def _handler(routes):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            status, headers, body = routes.get(self.path, (404, [], b"nf"))
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    return H


@contextlib.contextmanager
def serve(routes):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _handler(routes))
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


OK_ROUTE = {"/": (200, [("Content-Type", "text/plain"), ("Server", "cloudflare"), ("CF-RAY", "8a1f2c3d4e5f6a7b-BOM")], b"hi")}


class PipelineCallbackTests(unittest.TestCase):
    def test_on_start_is_called_before_each_layer_in_order(self):
        events = []
        with serve(OK_ROUTE) as port:
            run_pipeline(parse_target(f"http://127.0.0.1:{port}/"), timeout=3,
                         on_start=lambda n: events.append(("start", n)), on_result=lambda r: events.append(("done", r.layer)))
        self.assertEqual(events, [(a, n) for n in ("dns", "tcp", "tls", "http") for a in ("start", "done")])

    def test_later_layers_never_start_after_a_failure(self):
        started = []
        run_pipeline(parse_target(f"http://127.0.0.1:{closed_port()}/"), timeout=6, on_start=started.append)
        self.assertEqual(started, ["dns", "tcp"])

    def test_old_call_style_still_works(self):
        with serve(OK_ROUTE) as port:
            results = run_pipeline(parse_target(f"http://127.0.0.1:{port}/"), timeout=3)
        self.assertTrue(all(r.ok for r in results))


# ---------------------------------------------------------------- the CLI end to end
class CliTests(unittest.TestCase):
    def run_cli(self, url, *flags, console=None):
        out = io.StringIO()
        report = os.path.join(tempfile.mkdtemp(), "r.json")
        ctx = mock.patch.object(cli, "console", console) if console else contextlib.nullcontext()
        with ctx, contextlib.redirect_stdout(out):
            code = cli.main([url, "--timeout", "6", "--report", report, *flags])
        return code, out.getvalue(), report

    def test_default_view_is_the_short_summary(self):
        with serve(OK_ROUTE) as port:
            code, text, report = self.run_cli(f"http://127.0.0.1:{port}/")
        self.assertEqual(code, 0)
        for word in ("Tracing", "YOU", "ALL GOOD", "IN FRONT OF THE SITE", "RESULT", "cloudflare"):
            self.assertIn(word, text)
        self.assertNotIn("DETAILS", text)
        self.assertNotIn("\x1b", text)                              # terminal nahi, toh koi escape codes nahi
        with open(report, encoding="utf-8") as f:
            self.assertTrue(json.load(f)["verdict"]["ok"])

    def test_header_time_and_result_total_are_the_same_number(self):
        with serve(OK_ROUTE) as port:
            _, text, _ = self.run_cli(f"http://127.0.0.1:{port}/")
        header = re.search(r"Tracing \S+\s+(\d+(?:\.\d+)? (?:ms|s))", text).group(1)
        total = re.search(r"\(total (\d+(?:\.\d+)? (?:ms|s))\)", text).group(1)
        self.assertEqual(header, total)

    def test_result_box_uses_the_wall_clock_time_it_is_given(self):
        ok = mock.Mock(ok=True, notes=[])
        self.assertIn("total 1.2 s", plain(ui.result_box(ok, [res("dns", ms=5)], 1234)))
        self.assertIn("total 5.0 ms", plain(ui.result_box(ok, [res("dns", ms=5)])))      # purana tareeka fallback

    def test_failure_summary_says_where_how_sure_and_what_next(self):
        code, text, _ = self.run_cli(f"http://127.0.0.1:{closed_port()}/")
        self.assertEqual(code, 1)
        for word in ("BROKE AT TCP", "How sure about the cause", "Check next", "not run"):
            self.assertIn(word, text)
        self.assertNotIn("ALL GOOD", text)
        self.assertNotIn("IN FRONT OF THE SITE", text)              # HTTP chala hi nahi: khali section nahi
        self.assertIn("sure", text)                                 # REFUSED ka cause pakka hai

    def test_a_low_confidence_cause_is_called_a_guess(self):
        v = mock.Mock(ok=False, failed_layer="tcp", headline="No reply", confidence="low", why="No answer. Firewall maybe.",
                      next_checks=["try another network"], notes=[])
        s = plain(ui.result_box(v, []))
        self.assertIn("only a guess", s)
        self.assertIn("Why: No answer.", s)
        self.assertNotIn("Firewall maybe", s)                       # sirf pehla vaakya

    def test_details_flag_adds_the_full_per_layer_view(self):
        with serve(OK_ROUTE) as port:
            code, text, _ = self.run_cli(f"http://127.0.0.1:{port}/", "--details")
        self.assertEqual(code, 0)
        for word in ("DETAILS", "hop 1", "EVIDENCE", "VERDICT", "PATH"):
            self.assertIn(word, text)

    def test_animation_runs_only_on_a_terminal_and_can_be_switched_off(self):
        def tty():
            return Console(file=io.StringIO(), force_terminal=True, width=100, color_system="standard")

        with serve(OK_ROUTE) as port:
            c1 = tty()
            self.run_cli(f"http://127.0.0.1:{port}/", console=c1)
            c2 = tty()
            self.run_cli(f"http://127.0.0.1:{port}/", "--no-anim", console=c2)
        hide_cursor = "\x1b[?25l"                                    # Live shuru hote hi cursor chhupata hai
        self.assertIn(hide_cursor, c1.file.getvalue())
        self.assertIn("ALL GOOD", c1.file.getvalue())
        self.assertNotIn(hide_cursor, c2.file.getvalue())
        self.assertIn("ALL GOOD", c2.file.getvalue())


if __name__ == "__main__":
    unittest.main()
