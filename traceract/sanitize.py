"""Stage 14: server-controlled text ko terminal/report ke liye safe banao.

Headers, URLs aur body snippets server bhejta hai. ANSI/OSC sequences (ESC `]8;;...BEL`) terminal mein
hyperlink spoof kar sakte hain, title badal sakte hain, cursor hila sakte hain. Isliye output boundary pe
C0/C1 control characters ko visible `\\xNN` text mein badal dete hain -- raw byte kabhi pass nahi hota.

Rule: layers raw data collect karti hain; sanitization sirf display/serialization boundary pe hoti hai.
"""
from __future__ import annotations


def sanitize_text(value: object, *, keep_newlines: bool = False) -> str:
    """Control characters ko visible escape text mein badlo. Normal UTF-8 waise hi rehta hai.

    `keep_newlines=True` tab use karo jab multi-line prose ho (JSON body snippets); tab bhi ESC/OSC
    aur baaki C0/C1 escape hote hain.
    """
    if value is None:
        return ""
    out: list[str] = []
    for ch in str(value):
        code = ord(ch)
        if ch == "\n" and keep_newlines:
            out.append(ch)
            continue
        if ch == "\t" and keep_newlines:
            out.append(ch)
            continue
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def sanitize_data(value, *, keep_newlines: bool = True):
    """JSON/report ke liye nested strings sanitize karo; structure waisa hi rehta hai."""
    if isinstance(value, str):
        return sanitize_text(value, keep_newlines=keep_newlines)
    if isinstance(value, dict):
        return {k: sanitize_data(v, keep_newlines=keep_newlines) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_data(v, keep_newlines=keep_newlines) for v in value]
    if isinstance(value, tuple):
        return tuple(sanitize_data(v, keep_newlines=keep_newlines) for v in value)
    return value
