"""Stage 14 security tests: server ke bheje control characters terminal/report mein na jaayein.

Location/Server/Via server-controlled hote hain. ANSI/OSC sequences terminal mein hyperlink spoof kar sakte hain,
window title badal sakte hain, ya cursor hila sakte hain. Markdown/JSON reports bhi inhe carry na karein.
"""
import io
import json
import threading
import unittest
from dataclasses import asdict
from http.server import ThreadingHTTPServer
from unittest import mock

from rich.console import Console

from traceract import render, ui
from traceract.layers import http_layer
from traceract.models import Evidence, LayerResult
from traceract.report import to_markdown
from traceract.sanitize import sanitize_data, sanitize_text
from traceract.target import parse_target
from traceract.verdict import build_verdict
from tests.test_http import Handler

CSI = "\x1b[2J"                       # screen clear
OSC = "\x1b]8;;http://evil.example/\x07"   # clickable hyperlink
BEL = "\x07"


def plain(renderable, width=120):
    out = io.StringIO()
    Console(file=out, width=width, force_terminal=False, color_system=None).print(renderable)
    return out.getvalue()


class EvilHandler(Handler):
    def do_GET(self):
        if self.path == "/evil":
            self._send(200, b"<html>ok</html>", [
                ("Content-Type", "text/html"),
                ("Server", "evil" + OSC + "server"),
                ("Location", "http://ok/" + CSI),
                ("X-Cache", "HIT" + BEL),
            ])
        else:
            super().do_GET()


class SanitizeTextTests(unittest.TestCase):
    def test_ansi_csi_is_replaced_not_passed_through(self):
        s = sanitize_text("before" + CSI + "after")
        self.assertNotIn("\x1b", s)
        self.assertNotIn("\x07", s)
        self.assertIn("\\x1b", s)
        self.assertIn("before", s)
        self.assertIn("after", s)

    def test_osc_and_bel_are_replaced(self):
        s = sanitize_text("x" + OSC + "y")
        self.assertNotIn("\x1b", s)
        self.assertNotIn("\x07", s)

    def test_normal_utf8_and_text_are_untouched(self):
        self.assertEqual(sanitize_text("héllo → 世界"), "héllo → 世界")

    def test_newlines_and_tabs_are_escaped_by_default(self):
        self.assertEqual(sanitize_text("a\nb\tc"), "a\\x0ab\\x09c")
        self.assertEqual(sanitize_text("a\nb", keep_newlines=True), "a\nb")

    def test_c1_and_del_are_escaped(self):
        s = sanitize_text("a\u009bb\x7fc")
        self.assertNotIn("\u009b", s)
        self.assertNotIn("\x7f", s)


class RenderBoundaryTests(unittest.TestCase):
    def setUp(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), EvilHandler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            t = parse_target(f"http://127.0.0.1:{srv.server_address[1]}/evil")
            prior = [LayerResult(layer="tcp", ok=True, data={"connected_ip": "127.0.0.1"})]
            self.http = http_layer.run(t, 5, prior=prior)
        finally:
            srv.shutdown(); srv.server_close()
        self.results = [
            LayerResult(layer="dns", ok=True, data={"addresses": [{"ip": "127.0.0.1"}]}),
            LayerResult(layer="tcp", ok=True, data={"port": 80, "attempts": []}),
            LayerResult(layer="tls", ok=True, data={"skipped": True}),
            self.http,
        ]
        self.evidence = [Evidence("evil", "cdn", "http", "header server", "high", "evil" + OSC, "", "live")]
        self.verdict = build_verdict(self.results, self.evidence, t)

    def test_details_renderer_never_emits_escape_or_bel(self):
        out = io.StringIO()
        c = Console(file=out, width=140, force_terminal=False, color_system=None)
        with mock.patch.object(render, "console", c):
            render.render_result(self.http)
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)

    def test_markdown_never_emits_escape_or_bel(self):
        md = to_markdown(parse_target("http://127.0.0.1/evil"), self.results, self.evidence, self.verdict)
        self.assertNotIn("\x1b", md)
        self.assertNotIn("\x07", md)

    def test_in_front_table_never_emits_escape_or_bel(self):
        rows = ui.in_front_rows(self.evidence)
        text = repr(rows)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)

    def test_result_box_never_emits_escape_or_bel(self):
        v = mock.Mock(ok=False, failed_layer="http", headline="bad " + OSC, confidence="high",
                      why="why " + CSI, next_checks=["fix " + OSC], notes=["note " + BEL])
        text = plain(ui.result_box(v, self.results))
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)

    def test_json_payload_is_sanitized_before_writing(self):
        payload = {"results": [asdict(r) for r in self.results], "evidence": [asdict(e) for e in self.evidence],
                   "verdict": asdict(self.verdict), "raw": "a" + CSI + "b"}
        encoded = json.dumps(sanitize_data(payload))
        self.assertNotIn("\x1b", encoded)
        self.assertNotIn("\x07", encoded)
        self.assertNotIn("\\u001b", encoded)      # escaped form bhi raw control nahi


if __name__ == "__main__":
    unittest.main()
