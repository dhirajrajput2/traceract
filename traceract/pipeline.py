"""Layers ko order mein chalao. Pehli failure pe ruk jao -- DNS fail hua to TCP ka sawal hi nahi."""
from __future__ import annotations

from typing import Callable

from .layers import dns_layer, http_layer, tcp_layer, tls_layer
from .models import LayerResult, Target

# Naya stage = yaha ek line. (detection engine alag hai, layers yahi 4 hain)
LAYERS: list[tuple[str, Callable[..., LayerResult]]] = [
    ("dns", dns_layer.run),
    ("tcp", tcp_layer.run),
    ("tls", tls_layer.run),
    ("http", http_layer.run),
]


def run_pipeline(target: Target, timeout: float = 5.0, on_result=None, on_start=None,
                 cafile: str | None = None) -> list[LayerResult]:
    results: list[LayerResult] = []
    for name, run in LAYERS:
        if on_start:
            on_start(name)  # animation ko pata chale ki ab kaunsi layer chal rahi hai
        kwargs = {"timeout": timeout, "prior": results}   # prior = ab tak ke results
        if name in ("tls", "http"):
            kwargs["cafile"] = cafile                    # CLI --cafile: custom/private CA bundle
        result = run(target, **kwargs)
        results.append(result)
        if on_result:
            on_result(result)  # turant dikhao, poore pipeline ka wait mat karo
        if not result.ok:
            break
    return results
