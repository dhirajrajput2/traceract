"""Stage 19: minimal local browser UI on the same diagnosis engine.

Sirf 127.0.0.1 pe bind, Host header localhost/127.0.0.1 hona zaroori,
aur browser read-only hai: koi --fix/action execution yahan nahi hota.
"""
from __future__ import annotations

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .sanitize import sanitize_text
from .target import TargetError

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>traceract</title>
<style>
  body { font: 14px/1.45 system-ui, sans-serif; margin: 0; padding: 20px; color: #17202a; background: #f6f8fa; }
  main { max-width: 980px; margin: 0 auto; }
  h1 { margin: 0 0 14px; font-size: 22px; }
  form { background: #fff; border: 1px solid #d0d7de; border-radius: 6px; padding: 14px; }
  label { display: block; margin: 0 0 10px; font-weight: 600; }
  input { display: block; width: 100%; box-sizing: border-box; margin-top: 4px; padding: 6px 8px; font: inherit; }
  button { padding: 7px 12px; font: inherit; cursor: pointer; }
  #go { font-weight: 600; }
  .error { color: #b42318; background: #fef3f2; border: 1px solid #fecdca; padding: 10px; border-radius: 6px; margin: 12px 0; display: none; white-space: pre-wrap; }
  section { background: #fff; border: 1px solid #d0d7de; border-radius: 6px; padding: 12px 14px; margin-top: 12px; }
  h2 { font-size: 16px; margin: 0 0 8px; }
  h3 { font-size: 14px; margin: 10px 0 4px; }
  .muted { color: #57606a; }
  .timeline .layer { border-left: 4px solid #d0d7de; padding: 4px 8px; margin: 4px 0; }
  .timeline .layer.ok { border-left-color: #1a7f37; }
  .timeline .layer.fail { border-left-color: #cf222e; }
  .timeline .layer.skipped, .timeline .layer.not-run { color: #57606a; }
  .layer strong { display: inline-block; min-width: 54px; }
  .state { margin-right: 8px; }
  .ms, .code, .detail { color: #57606a; margin-left: 8px; }
  .detail { display: block; margin-left: 0; margin-top: 2px; }
  .headline { font-size: 16px; font-weight: 700; margin-bottom: 4px; }
  .headline.ok { color: #1a7f37; }
  .headline.fail { color: #cf222e; }
  .cmd { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 6px 0; }
  .cmd code { background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 4px; padding: 4px 6px; white-space: pre-wrap; word-break: break-word; }
  .cmd .label { font-weight: 700; }
  .copy { padding: 2px 7px; font-size: 12px; }
  .step { border-top: 1px solid #eaeef2; padding: 8px 0; }
  .marker { font-weight: 700; }
  .marker.warn { color: #9a6700; }
  ul { margin: 4px 0; padding-left: 20px; }
</style>
</head>
<body>
<main>
  <h1>traceract <span class="muted">local, read-only</span></h1>
  <form id="diag-form">
    <label>URL <input id="url" name="url" placeholder="https://example.com/" required autocomplete="off"></label>
    <label>Upstream (optional) <input id="upstream" name="upstream" placeholder="127.0.0.1:8000" autocomplete="off"></label>
    <label>Service (optional) <input id="service" name="service" placeholder="nginx" autocomplete="off"></label>
    <label>Proxy config (optional) <input id="proxy_config" name="proxy_config" placeholder="/etc/nginx/nginx.conf" autocomplete="off"></label>
    <button id="go" type="submit">Diagnose</button>
  </form>
  <div id="error" class="error" role="alert"></div>
  <div id="out"></div>
</main>
<script>
(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function textList(items) {
    var ul = el("ul");
    (Array.isArray(items) ? items : []).forEach(function (item) {
      ul.appendChild(el("li", null, typeof item === "string" ? item : JSON.stringify(item)));
    });
    return ul;
  }
  function copyButton(text) {
    var b = el("button", "copy", "Copy");
    b.type = "button";
    b.addEventListener("click", function () {
      function done(ok) {
        b.textContent = ok ? "Copied" : "Copy failed";
        setTimeout(function () { b.textContent = "Copy"; }, 1200);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { fallback(); });
      } else { fallback(); }
      function fallback() {
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        var ok = false;
        try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
        document.body.removeChild(ta);
        done(ok);
      }
    });
    return b;
  }
  function cmdLine(command, label) {
    var wrap = el("div", "cmd");
    if (label) wrap.appendChild(el("span", "label", label));
    var text = String(command || "");
    wrap.appendChild(el("code", null, text));
    wrap.appendChild(copyButton(text));
    return wrap;
  }
  function section(title) {
    var s = el("section");
    s.appendChild(el("h2", null, title));
    return s;
  }
  function showError(message) {
    var box = $("error");
    box.textContent = message ? String(message) : "";
    box.style.display = message ? "block" : "none";
  }
  function render(data) {
    var out = $("out");
    out.replaceChildren();
    var verdict = data.verdict || {};
    var results = Array.isArray(data.results) ? data.results : [];

    var tl = section("Layer timeline");
    var byLayer = {};
    results.forEach(function (r) { if (r && r.layer) byLayer[r.layer] = r; });
    var strip = Array.isArray(verdict.strip) ? verdict.strip : [];
    var timeline = el("div", "timeline");
    if (strip.length) {
      strip.forEach(function (s) {
        var r = byLayer[s.layer] || {};
        var state = String(s.state || "");
        var row = el("div", "layer " + state.replace(/\s+/g, "-"));
        row.appendChild(el("strong", null, String(s.layer || "").toUpperCase()));
        row.appendChild(el("span", "state", state));
        if (s.code) row.appendChild(el("span", "code", s.code));
        if (typeof r.duration_ms === "number") row.appendChild(el("span", "ms", r.duration_ms.toFixed(1) + " ms"));
        if (r.error) row.appendChild(el("span", "detail", r.error));
        timeline.appendChild(row);
      });
    } else {
      results.forEach(function (r) {
        var row = el("div", "layer " + (r.ok ? "ok" : "fail"));
        row.appendChild(el("strong", null, String(r.layer || "").toUpperCase()));
        row.appendChild(el("span", "state", r.ok ? "ok" : "FAIL"));
        if (r.error) row.appendChild(el("span", "detail", r.error));
        timeline.appendChild(row);
      });
    }
    tl.appendChild(timeline);
    out.appendChild(tl);

    var vd = section("Verdict");
    vd.appendChild(el("div", "headline " + (verdict.ok ? "ok" : "fail"), verdict.headline || ""));
    if (verdict.confidence) vd.appendChild(el("div", null, "Confidence: " + verdict.confidence));
    if (verdict.why) vd.appendChild(el("p", null, verdict.why));
    if (Array.isArray(verdict.based_on) && verdict.based_on.length) {
      vd.appendChild(el("h3", null, "Based on"));
      vd.appendChild(textList(verdict.based_on));
    }
    out.appendChild(vd);

    var ev = section("Evidence");
    if (Array.isArray(verdict.evidence) && verdict.evidence.length) ev.appendChild(textList(verdict.evidence));
    else ev.appendChild(el("p", "muted", "No evidence entries."));
    out.appendChild(ev);

    var lc = section("Likely causes");
    if (Array.isArray(verdict.likely_causes) && verdict.likely_causes.length) lc.appendChild(textList(verdict.likely_causes));
    else lc.appendChild(el("p", "muted", "No likely causes listed."));
    out.appendChild(lc);

    var steps = Array.isArray(verdict.next_steps) ? verdict.next_steps : [];
    var checks = steps.filter(function (s) { return s && s.command && !s.label; });
    var verifies = steps.filter(function (s) { return s && s.command && s.label; });

    var ns = section("Next steps");
    if (checks.length) {
      checks.forEach(function (s, i) {
        var item = el("div", "step");
        item.appendChild(el("div", null, (i + 1) + "."));
        item.appendChild(cmdLine(s.command));
        if (s.expect) item.appendChild(el("div", "muted", "expect: " + s.expect));
        ns.appendChild(item);
      });
    } else if (Array.isArray(verdict.next_checks) && verdict.next_checks.length) {
      ns.appendChild(textList(verdict.next_checks));
    } else {
      ns.appendChild(el("p", "muted", "No next steps."));
    }
    out.appendChild(ns);

    var fx = section("Fix steps (read-only: nothing is executed from this page)");
    var fixes = Array.isArray(verdict.fix_steps) ? verdict.fix_steps : [];
    if (fixes.length) {
      fixes.forEach(function (s, i) {
        var item = el("div", "step");
        var marker = s && s.changes_system ? "[CHANGES SYSTEM]" : "[read-only diagnostic]";
        item.appendChild(el("div", "marker " + (s && s.changes_system ? "warn" : "muted"), (i + 1) + ". " + marker));
        if (s && s.command) item.appendChild(cmdLine(s.command));
        if (s && s.changes) item.appendChild(el("div", "muted", "changes: " + s.changes));
        if (s && s.expect) item.appendChild(el("div", "muted", "expect: " + s.expect));
        if (s && s.undo) item.appendChild(el("div", "muted", "undo: " + s.undo));
        fx.appendChild(item);
      });
    } else {
      fx.appendChild(el("p", "muted", "No fix steps."));
    }
    out.appendChild(fx);

    var vf = section("Verify");
    if (verifies.length) {
      verifies.forEach(function (s) {
        vf.appendChild(cmdLine(s.command, s.label || "Verify:"));
        if (s.expect) vf.appendChild(el("div", "muted", "expect: " + s.expect));
      });
    } else {
      vf.appendChild(el("p", "muted", "No verify command."));
    }
    out.appendChild(vf);

    if (Array.isArray(verdict.notes) && verdict.notes.length) {
      var nt = section("Notes");
      nt.appendChild(textList(verdict.notes));
      out.appendChild(nt);
    }
  }
  $("diag-form").addEventListener("submit", function (event) {
    event.preventDefault();
    showError("");
    var button = $("go");
    button.disabled = true;
    button.textContent = "Diagnosing...";
    fetch("/api/diagnose", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: $("url").value,
        upstream: $("upstream").value,
        service: $("service").value,
        proxy_config: $("proxy_config").value
      })
    }).then(function (resp) {
      return resp.json().then(function (body) {
        if (!resp.ok) throw new Error(body && body.error ? body.error : "Request failed (" + resp.status + ")");
        return body;
      });
    }).then(function (data) {
      render(data);
    }).catch(function (err) {
      $("out").replaceChildren();
      showError(err && err.message ? err.message : String(err));
    }).then(function () {
      button.disabled = false;
      button.textContent = "Diagnose";
    });
  });
})();
</script>
</body>
</html>
"""


def _valid_host(header: str | None) -> bool:
    """Host header sirf localhost ya 127.0.0.1 (optional port ke saath) allow karo."""
    if not header:
        return False
    host = header.strip().lower()
    if not host or host.startswith("[") or " " in host:
        return False
    if ":" in host:
        host, _, port = host.rpartition(":")
        if not port.isdigit():
            return False
    return host in ("localhost", "127.0.0.1")


def _verify_command(url: str, upstream_spec: tuple[str, int] | None, service: str | None,
                    proxy_config: str | None) -> str:
    clean_url = re.sub(r"(?i)(https?://)[^/\s@]*@", r"\1", url)
    parts = ["trace", clean_url]
    if upstream_spec:
        host, port = upstream_spec
        up = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
        parts += ["--upstream", up]
    if service:
        parts += ["--service", service]
    if proxy_config:
        parts += ["--proxy-config", proxy_config]
    return " ".join(f'"{p}"' if any(c.isspace() for c in p) else p for p in parts)


class Handler(BaseHTTPRequestHandler):
    server_version = "traceract"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status: int, ctype: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, "application/json; charset=utf-8",
                   json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def parse_request(self):
        if not super().parse_request():
            return False
        if not _valid_host(self.headers.get("Host")):
            self._send(403, "text/plain; charset=utf-8", b"Forbidden: invalid Host header\n")
            return False
        return True

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, "text/html; charset=utf-8", PAGE.encode("utf-8"))
        elif path == "/favicon.ico":
            self._send(204, "image/x-icon", b"")
        else:
            self._send(404, "text/plain; charset=utf-8", b"Not found\n")

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/api/diagnose":
            self._send(404, "text/plain; charset=utf-8", b"Not found\n")
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if length < 0 or length > 65536:
            self._json(400, {"error": "invalid request body size"})
            return
        try:
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            self._json(400, {"error": "request body must be valid JSON"})
            return
        if not isinstance(data, dict):
            self._json(400, {"error": "request body must be a JSON object"})
            return
        url = data.get("url") if isinstance(data.get("url"), str) else ""
        upstream_text = data.get("upstream") if isinstance(data.get("upstream"), str) else ""
        service = data.get("service") if isinstance(data.get("service"), str) else ""
        proxy_config = data.get("proxy_config") if isinstance(data.get("proxy_config"), str) else ""
        if not url.strip():
            self._json(400, {"error": "URL is required"})
            return
        upstream_spec = None
        if upstream_text.strip():
            from .cli import host_port
            try:
                upstream_spec = host_port(upstream_text.strip())
            except Exception as exc:
                self._json(400, {"error": sanitize_text(str(exc))})
                return
        from .cli import diagnose_payload
        try:
            command = _verify_command(url.strip(), upstream_spec, service.strip() or None,
                                      proxy_config.strip() or None)
            payload = diagnose_payload(url.strip(), timeout=float(getattr(self.server, "diagnose_timeout", 5.0)),
                                       upstream_spec=upstream_spec, service=service.strip() or None,
                                       proxy_config=proxy_config.strip() or None, command=command)
        except TargetError as exc:
            self._json(400, {"error": sanitize_text(str(exc))})
            return
        except Exception as exc:
            self._json(500, {"error": sanitize_text(f"{type(exc).__name__}: {exc}")})
            return
        self._json(200, payload)


def make_server(port: int = 8765, timeout: float = 5.0) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    server.diagnose_timeout = timeout
    return server


def serve(port: int = 8765, timeout: float = 5.0) -> int:
    try:
        server = make_server(port, timeout)
    except OSError as exc:
        print(f"trace: error: could not start web UI on 127.0.0.1:{port}: {exc}", file=sys.stderr)
        return 1
    actual = server.server_address[1]
    print(f"traceract web UI: http://127.0.0.1:{actual}/")
    print("Local only (127.0.0.1), read-only. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
    return 0
