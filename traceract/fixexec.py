"""Stage 18: opt-in local fix execution (`--fix`).

Sirf teen built-in actions chalte hain: service start/restart aur Nginx reload.
Commands list arguments ke saath `subprocess.run(shell=False)` se chalti hain, placeholder
wale steps skip hote hain, aur har action se pehle y/N poocha jata hai (default No).
Non-interactive session mein kuch bhi run nahi hota.
"""
from __future__ import annotations

import re
import shlex
import subprocess
import sys

from .sanitize import sanitize_text

_PLACEHOLDER = re.compile(r"<[^>]+>")
_SAFE_SERVICE = re.compile(r"^[A-Za-z0-9_.@-]+$")
ACTIONS = ("start_service", "restart_service", "reload_nginx")


def _windows() -> bool:
    return sys.platform.startswith("win")


def _macos() -> bool:
    return sys.platform == "darwin"


def _has_placeholder(value) -> bool:
    return isinstance(value, str) and bool(_PLACEHOLDER.search(value))


def _display(argv: list[str]) -> str:
    return subprocess.list2cmdline(argv) if _windows() else shlex.join(argv)


def eligible_action(step) -> str | None:
    """Action name agar step executable hai; print-only/skipped steps pe None."""
    if _macos() or not isinstance(step, dict) or not step.get("changes_system"):
        return None
    action = step.get("action")
    if action not in ACTIONS:
        return None
    service = step.get("service") or ""
    config = step.get("proxy_config") or ""
    if (_has_placeholder(service) or _has_placeholder(config)
            or _has_placeholder(step.get("command") or "")):
        return None
    if not isinstance(service, str) or not _SAFE_SERVICE.match(service):
        return None
    if not isinstance(config, str) or any(c in config for c in "\r\n\0"):
        return None
    return action


def build_commands(step: dict, action: str | None = None) -> list[list[str]]:
    """Built-in action ko argv lists mein badlo (koi shell string nahi)."""
    if _macos():
        return []
    action = action or step.get("action")
    service = str(step.get("service") or "")
    config = str(step.get("proxy_config") or "")
    if not _SAFE_SERVICE.match(service):
        return []
    if action == "start_service":
        return ([["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Start-Service", "-Name", service]]
                if _windows() else [["systemctl", "start", service]])
    if action == "restart_service":
        return ([["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Restart-Service", "-Name", service]]
                if _windows() else [["systemctl", "restart", service]])
    if action == "reload_nginx":
        check = ["nginx", "-t"] + (["-c", config] if config else [])
        reload_cmd = (["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Restart-Service", "-Name", service]
                      if _windows() else ["systemctl", "reload", service])
        return [check, reload_cmd]
    return []


def run_fix_steps(steps, *, input_fn=None, out=None, interactive: bool | None = None) -> list[dict]:
    """Eligible steps prompt ke saath chalao; pehli failure pe ruk jao.

    Return: executed actions [{"action", "command", "exit_code", "ok"}].
    """
    out = out or print
    if _macos():
        out("--fix: print-only on macOS, so no fix actions were run.")
        return []
    if interactive is None:
        try:
            interactive = bool(sys.stdin.isatty())
        except Exception:
            interactive = False
    if not interactive:
        out("--fix: non-interactive session, so no fix actions were run.")
        return []
    ask = input_fn or input
    executed: list[dict] = []
    for step in steps or []:
        action = eligible_action(step)
        if not action:
            continue
        commands = build_commands(step, action)
        if not commands:
            continue
        shown = [sanitize_text(_display(argv)) for argv in commands]
        out(f"Fix action ({action.replace('_', ' ')}):")
        for line in shown:
            out(f"  {line}")
        try:
            answer = ask("Run this action? [y/N] ")
        except EOFError:
            answer = ""
        if str(answer).strip().lower() not in ("y", "yes"):
            out("  skipped (default is no).")
            continue
        for argv, line in zip(commands, shown):
            record = {"action": action, "command": line}
            try:
                proc = subprocess.run(argv, shell=False)
                code = proc.returncode
            except OSError as exc:
                code = 127
                out(f"  could not start: {sanitize_text(str(exc))}")
            record["exit_code"] = code
            record["ok"] = code == 0
            executed.append(record)
            out(f"  exit code: {code}")
            if code != 0:
                out("  stopped: action failed.")
                return executed
    return executed
