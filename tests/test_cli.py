"""Stage 14 (B6): CLI validation aur file-write failures -- traceback nahi, saaf message + exit code.

Exit codes jo README promise karta hai: 0 sab ok, 1 layer fail (ya likhne mein fail), 2 galat input.
"""
import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from traceract import cli
from tests.test_http import Handler


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.srv.daemon_threads = True
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}/"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def test_timeout_must_be_positive_finite_and_bounded(self):
        for bad in ("-1", "0", "nan", "inf", "-inf", "abc", "301", "1e309"):
            with self.subTest(bad=bad):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    cli._build_parser().parse_args([self.url, "--timeout", bad])
                self.assertEqual(caught.exception.code, 2)
                text = err.getvalue()
                self.assertIn("timeout", text.lower())
                self.assertNotIn("Traceback", text)

    def test_timeout_accepts_sane_values(self):
        p = cli._build_parser()
        for good, expected in (("0.5", 0.5), ("5", 5.0), ("300", 300.0)):
            self.assertEqual(p.parse_args([self.url, "--timeout", good]).timeout, expected)

    def test_bad_url_exits_2_with_a_clean_message(self):
        code, _, err = run_cli("http://", "--no-anim")
        self.assertEqual(code, 2)
        self.assertIn("trace: error:", err)
        self.assertNotIn("Traceback", err)

    def test_report_path_that_is_a_directory_is_a_clean_error(self):
        code, _, err = run_cli(self.url, "--no-anim", "--report", tempfile.mkdtemp())
        self.assertEqual(code, 1)
        self.assertIn("could not write", err)
        self.assertIn("report", err.lower())
        self.assertNotIn("Traceback", err)

    def test_md_path_in_a_missing_directory_is_a_clean_error(self):
        missing = os.path.join(tempfile.mkdtemp(), "no-such-dir", "r.md")
        code, _, err = run_cli(self.url, "--no-anim", "--md", missing)
        self.assertEqual(code, 1)
        self.assertIn("could not write", err)
        self.assertIn("markdown", err.lower())
        self.assertNotIn("Traceback", err)

    def test_successful_report_and_md_still_work(self):
        d = tempfile.mkdtemp()
        report, md = os.path.join(d, "r.json"), os.path.join(d, "r.md")
        code, out, err = run_cli(self.url, "--no-anim", "--report", report, "--md", md)
        self.assertEqual((code, err), (0, ""))
        with open(report, encoding="utf-8") as f:
            self.assertTrue(json.load(f)["verdict"]["ok"])
        with open(md, encoding="utf-8") as f:
            self.assertIn("# traceract report:", f.read())
        self.assertIn("report saved:", out)

    def test_unexpected_exception_is_a_clean_internal_error(self):
        with mock.patch.object(cli, "run_pipeline", side_effect=RuntimeError("boom")):
            code, _, err = run_cli(self.url, "--no-anim")
        self.assertEqual(code, 1)
        self.assertIn("internal error", err)
        self.assertIn("boom", err)
        self.assertNotIn("Traceback", err)

    def test_missing_cafile_is_a_clean_input_error(self):
        # C1: --cafile file na ho to exit 2 + saaf message, TLS layer tak nahi jaata.
        missing = os.path.join(tempfile.mkdtemp(), "no-such-ca.pem")
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            cli._build_parser().parse_args([self.url, "--cafile", missing])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("CA bundle not found", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_unusable_cafile_content_is_a_clean_input_error(self):
        # C1: khali/galat PEM pehle "internal error ... this is a bug" ban jaata tha. Ab exit 2 + saaf message.
        d = tempfile.mkdtemp()
        for name, content in (("empty", ""), ("text", "this is not a certificate\n")):
            with self.subTest(cafile=name):
                bad = os.path.join(d, f"{name}.pem")
                with open(bad, "w", encoding="utf-8") as f:
                    f.write(content)
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    cli.main([self.url, "--no-anim", "--cafile", bad])
                self.assertEqual(caught.exception.code, 2)
                message = err.getvalue()
                self.assertIn("--cafile", message)
                self.assertIn(bad, message)
                self.assertNotIn("this is a bug in traceract", message)
                self.assertNotIn("Traceback", message)

    def test_cafile_is_passed_to_tls_and_http_only(self):
        # C1: CLI flag pipeline se layers tak pahunchni chahiye; dns/tcp ko cafile ka matlab nahi.
        from traceract import pipeline
        from traceract.models import LayerResult
        seen = {}

        def layer(name):
            def run(target, timeout=5.0, prior=None, cafile="absent"):
                seen[name] = cafile
                return LayerResult(layer=name, ok=True, data={})
            return run

        fake = [(name, layer(name)) for name in ("dns", "tcp", "tls", "http")]
        d = tempfile.mkdtemp()
        cafile = os.path.join(d, "ca.pem")
        with open(cafile, "w", encoding="utf-8") as f:
            f.write("")
        with mock.patch.object(pipeline, "LAYERS", fake):
            pipeline.run_pipeline(cli.parse_target(self.url), timeout=1, cafile=cafile)
        self.assertEqual(seen, {"dns": "absent", "tcp": "absent", "tls": cafile, "http": cafile})

    def test_url_userinfo_is_not_written_to_json_or_markdown(self):
        # C7: --report/--md mein `user:secret@` persist nahi hona chahiye.
        d = tempfile.mkdtemp()
        report, md = os.path.join(d, "r.json"), os.path.join(d, "r.md")
        url = self.url.replace("http://", "http://user:secret@")
        code, out, err = run_cli(url, "--no-anim", "--details", "--report", report, "--md", md)
        self.assertEqual((code, err), (0, ""))
        with open(report, encoding="utf-8") as f:
            json_text = f.read()
        with open(md, encoding="utf-8") as f:
            md_text = f.read()
        for name, text in (("stdout", out), ("json", json_text), ("markdown", md_text)):
            with self.subTest(path=name):
                self.assertNotIn("secret", text)
        payload = json.loads(json_text)
        self.assertEqual(payload["target"]["host"], "127.0.0.1")
        self.assertNotIn("user:", payload["target"]["original"])


class ErrorOutputSanitizationTests(unittest.TestCase):
    """F7: error messages bhi terminal boundary hain -- ESC/BEL/OSC kabhi raw stderr pe na jaayein.

    Internal exception text mein server-controlled bytes ho sakte hain (hostname, URL, TLS alert).
    ``trace: error:`` (TargetError) bhi user input ko message mein copy karta hai, isliye dono sanitized.
    """

    CSI = "\x1b[2J"
    OSC = "\x1b]8;;http://evil.example/\x07"     # clickable hyperlink / title spoof
    BEL = "\x07"

    def assert_no_raw_control(self, text):
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertNotIn("Traceback", text)

    def test_internal_error_message_is_sanitized(self):
        boom = f"x{self.CSI}{self.OSC}y{self.BEL}z"
        with mock.patch.object(cli, "run_pipeline", side_effect=RuntimeError(boom)):
            code, _, err = run_cli("http://127.0.0.1:9/", "--no-anim")
        self.assertEqual(code, 1)
        self.assertIn("internal error", err)
        self.assertIn("RuntimeError", err)
        self.assert_no_raw_control(err)
        self.assertIn("\\x1b", err)               # escaped, visible form
        self.assertIn("\\x07", err)

    def test_bad_url_message_is_sanitized(self):
        # parse_target user ke diye URL ko error message mein copy karta hai: wo bhi boundary hai.
        code, _, err = run_cli("http://bad" + self.CSI + "host" + self.BEL + "/", "--no-anim")
        self.assertEqual(code, 2)
        self.assertIn("trace: error:", err)
        self.assert_no_raw_control(err)
        self.assertIn("\\x1b", err)

    def test_sanitized_error_keeps_the_readable_part(self):
        with mock.patch.object(cli, "run_pipeline", side_effect=RuntimeError("disk" + self.BEL + "full")):
            code, _, err = run_cli("http://127.0.0.1:9/", "--no-anim")
        self.assertEqual(code, 1)
        self.assertIn("disk", err)
        self.assertIn("full", err)
        self.assert_no_raw_control(err)


class Cookie2Handler(Handler):
    """F1: purana RFC 2965 server -- `Set-Cookie2` bhi session token carry karta hai."""

    def do_GET(self):
        if self.path == "/cookie2":
            self._send(200, b"ok", [("Content-Type", "text/plain"),
                                    ("Set-Cookie2", "sess2=SECRETTOKEN2; Version=1; Secure")])
        else:
            super().do_GET()


class CookieRedactionEndToEndTests(unittest.TestCase):
    """F1: CLI ke saare output paths -- stdout, JSON report, markdown report."""

    def test_set_cookie2_value_never_reaches_stdout_json_or_markdown(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Cookie2Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        d = tempfile.mkdtemp()
        report, md = os.path.join(d, "r.json"), os.path.join(d, "r.md")
        try:
            code, out, err = run_cli(f"http://127.0.0.1:{srv.server_address[1]}/cookie2",
                                     "--no-anim", "--details", "--report", report, "--md", md)
        finally:
            srv.shutdown(); srv.server_close()
        self.assertEqual((code, err), (0, ""))
        with open(report, encoding="utf-8") as f:
            json_text = f.read()
        with open(md, encoding="utf-8") as f:
            md_text = f.read()
        texts = {"stdout": out, "json": json_text, "markdown": md_text}
        for name, text in texts.items():
            with self.subTest(path=name):
                self.assertNotIn("SECRETTOKEN2", text)
        # values redacted hain par naam aur header maujood hai (report useful rehti hai)
        payload = json.loads(texts["json"])
        hop = payload["results"][3]["data"]["hops"][0]
        self.assertEqual([c["name"] for c in hop["cookies"]], ["sess2"])
        values = [v for k, v in hop["headers"] if k.lower() == "set-cookie2"]
        self.assertEqual(len(values), 1)
        self.assertIn("hidden", values[0])
        self.assertIn("sess2", texts["stdout"])


if __name__ == "__main__":
    unittest.main()
