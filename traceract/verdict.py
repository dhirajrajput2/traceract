"""Stage 7: verdict engine. LayerResults + Evidence -> "kaha tuta, kyu tuta, kitne bharose se".

Rules (ye isi tool ki imaandari ka hissa hain):
  * `confidence` is baat ka hai ki CAUSE (wajah) kitni pakki hai, sirf symptom nahi. Symptom hamesha fact hai
    ("TCP timeout aaya"), par wajah ("firewall DROP") aksar andaaza hota hai. Wo low rehta hai.
  * Evidence (CDN/WAF) wajah ko mazboot karta hai, par kabhi confidence ko khud se upar nahi chadhata:
    403 + sirf "Cloudflare maujood hai" = low. 403 + "Cloudflare ka block page mila" = medium, aur high tab hi jab wo block-page rule asli block page pe dekha ja chuka ho (seen: live).
  * Har verdict ke saath `based_on` (kaunsa evidence) aur `next_checks` (agla kadam) aate hain.
  * Jo error code pehchana nahi, uska generic verdict low confidence pe aata hai. Crash nahi hota.
"""
from __future__ import annotations

import ipaddress
import sys
from dataclasses import dataclass, field

from .models import Evidence, LayerResult, Target

ORDER = ["dns", "tcp", "tls", "http"]
_EDGE_ROLES = {"cdn", "waf", "load-balancer"}
_RANK = {"high": 3, "medium": 2, "low": 1}


@dataclass
class Verdict:
    ok: bool
    strip: list[dict]                   # [{"layer": "dns", "state": "ok|fail|skipped|not run", "code": None}]
    failed_layer: str | None = None
    code: str | None = None
    headline: str = ""
    why: str = ""
    confidence: str | None = None       # None jab sab pass ho
    based_on: list[str] = field(default_factory=list)
    next_checks: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Stage 16: same structured data in CLI, JSON and Markdown (populated for the six covered cases).
    evidence: list[str] = field(default_factory=list)
    likely_causes: list[str] = field(default_factory=list)
    next_steps: list[dict] = field(default_factory=list)   # [{"command": str, "expect": str}]
    # Stage 17: guided remediation; traceract only prints these, never runs them.
    fix_steps: list[dict] = field(default_factory=list)    # [{"command","changes","expect","undo","changes_system"}]


@dataclass
class _Finding:
    headline: str
    why: str
    confidence: str
    based_on: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    likely_causes: list[str] = field(default_factory=list)
    next_steps: list[dict] = field(default_factory=list)
    fix_steps: list[dict] = field(default_factory=list)
    verify_expect: str = ""


# ---------------------------------------------------------------- helpers

def _cite(e: Evidence) -> str:
    return f"{e.component}: {e.signal} = {e.raw}"


def _edges(evidence: list[Evidence]) -> list[str]:
    """CDN/WAF/LB components jo kam se kam medium confidence se mile (sabse mazboot pehle)."""
    best: dict[str, int] = {}
    for e in evidence:
        if e.role in _EDGE_ROLES and e.confidence in ("high", "medium"):
            best[e.component] = max(best.get(e.component, 0), _RANK[e.confidence])
    return [c for c, _ in sorted(best.items(), key=lambda kv: (-kv[1], kv[0]))]


def _live(evidence: list[Evidence], component: str | None = None) -> bool:
    """Kya is component ka koi rule asli response pe dekha ja chuka hai (seen: live)? Docs-only rule pe confidence cap hota hai."""
    return any(e.seen == "live" for e in evidence if component is None or e.component == component)


def _edge_cites(evidence: list[Evidence], names: list[str]) -> list[str]:
    return [_cite(e) for e in evidence if e.component in names and e.role in _EDGE_ROLES][:3]


# ---------------------------------------------------------------- platform commands
# C9: pip-installable tool hai, isliye next-step commands us OS ke hone chahiye jis pe chal raha hai.
# Har helper ek hi jagah se `sys.platform` padhta hai (tests ke liye platform inject kiya ja sakta hai),
# taaki Windows-only text Linux/macOS output mein na aaye.

def _windows(platform: str | None = None) -> bool:
    return (sys.platform if platform is None else platform).startswith("win")


def _macos(platform: str | None = None) -> bool:
    return (sys.platform if platform is None else platform) == "darwin"


def _dns_cmd(host: str, server: str | None = None, platform: str | None = None) -> str:
    if _windows(platform):
        return f"Resolve-DnsName {host}" + (f" -Server {server}" if server else "")
    return f"dig {host}" + (f" @{server}" if server else "")


def _dns_records(host: str, platform: str | None = None) -> str:
    if _windows(platform):
        return f"Resolve-DnsName {host} -Type ANY / CNAME / MX"
    return f"dig {host} ANY CNAME MX"


def _dns_walk(host: str, platform: str | None = None) -> str:
    if _windows(platform):
        return f"Resolve-DnsName {host} -Type NS (or https://dnsviz.net for DNSSEC problems)"
    return f"dig +trace {host} (or https://dnsviz.net for DNSSEC problems)"


def _trace_cmd(target: str, platform: str | None = None) -> str:
    return f"{'tracert' if _windows(platform) else 'traceroute'} {target}"


def _curl(flags: str = "-v", platform: str | None = None) -> str:
    return f"{'curl.exe' if _windows(platform) else 'curl'} {flags}".rstrip()


def _last_hop(r: LayerResult) -> dict | None:
    hops = [h for h in (r.data or {}).get("hops", []) if "status" in h]
    return hops[-1] if hops else None


# ---------------------------------------------------------------- Stage 16: evidence / causes / read-only steps

def _step(command: str, expect: str) -> dict:
    return {"command": command, "expect": expect}


def _fix_step(command: str, changes: str, expect: str, undo: str, changes_system: bool = True,
              action: str | None = None, service: str | None = None,
              proxy_config: str | None = None) -> dict:
    """Stage 17: ek remediation step; changes_system True ho to output/JSON mein mark hota hai.

    Stage 18: action/service/proxy_config sirf built-in executable actions ke liye hain
    (start_service, restart_service, reload_nginx); baaki steps print-only rehte hain.
    """
    step = {"command": command, "changes": changes, "expect": expect, "undo": undo,
            "changes_system": changes_system}
    if action:
        step["action"] = action
        step["service"] = service or ""
        if proxy_config is not None:
            step["proxy_config"] = proxy_config
    return step


def _diag_step(step: dict) -> dict:
    """Cause unknown -> koi fix guess nahi; read-only diagnostic step hi."""
    return _fix_step(step["command"],
                     "nothing (read-only diagnostic; cause unknown, no fix guessed)",
                     step.get("expect", ""), "not needed (read-only)", False)


def _svc(service: str | None) -> str:
    return service or "<service-name>"


def _url_authority(host: str, port) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"


def _url_for(host: str, port, scheme: str = "https") -> str:
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{host_part}:{port}/"


def _listen_step(port) -> dict:
    if _windows():
        return _step(f"Get-NetTCPConnection -LocalPort {port} -State Listen",
                     "shows the listening process; when nothing is listening, Get-NetTCPConnection raises "
                     "'No MSFT_NetTCPConnection objects found'")
    if _macos():
        return _step(f"lsof -nP -iTCP:{port} -sTCP:LISTEN",
                     "shows the listening process and bind address; empty output means nothing is bound")
    return _step(f"ss -ltnp | grep ':{port}'",
                 "shows the listening process and bind address; empty means nothing is bound")


def _service_step(service: str | None = None) -> dict:
    svc = _svc(service)
    if _windows():
        return _step(f"Get-Service -Name {svc}",
                     "Status shows Running or Stopped for the backend service")
    if _macos():
        return _step(f"pgrep -fl {svc}",
                     "shows matching running process(es); empty output means it is not running")
    return _step(f"systemctl status {svc} --no-pager",
                 "Active: active (running) means the service is up; failed/inactive means it is down")


def _logs_step(what: str = "service", service: str | None = None) -> dict:
    if _windows():
        return _step("Get-Content -Path <log-file> -Tail 50",
                     f"look for crashes, restarts or errors in the {what} log near the time of the failure")
    if _macos():
        return _step("tail -n 50 <log-file>",
                     f"look for crashes, restarts or errors in the {what} log near the time of the failure")
    svc = _svc(service)
    return _step(f"journalctl -u {svc} -n 50 --no-pager",
                 f"look for crashes, restarts or errors in the {what} log near the time of the failure")


def _upstream_config_step(up_host: str, up_port, proxy_config: str | None = None) -> dict:
    if _windows():
        cmd = (f"Select-String -Path \"{proxy_config}\" -Pattern 'proxy_pass|upstream'"
               if proxy_config else "Select-String -Path <proxy-config> -Pattern 'proxy_pass|upstream'")
    elif _macos():
        cmd = (f"grep -nE 'proxy_pass|upstream' \"{proxy_config}\""
               if proxy_config else
               "grep -RnE 'proxy_pass|upstream' /opt/homebrew/etc/nginx /usr/local/etc/nginx 2>/dev/null")
    else:
        cmd = (f"grep -nE 'proxy_pass|upstream' \"{proxy_config}\""
               if proxy_config else "grep -RnE 'proxy_pass|upstream' /etc/nginx /etc/haproxy 2>/dev/null")
    return _step(cmd, f"the proxy's configured upstream matches {up_host}:{up_port}; a different address means "
                      "the proxy is not using it")


def _start_service_fix(service: str | None = None) -> dict:
    svc = _svc(service)
    action = "start_service"
    if _windows():
        cmd, undo_cmd = f"Start-Service -Name {svc}", f"Stop-Service -Name {svc}"
    elif _macos():
        cmd, undo_cmd, action = f"brew services start {svc}", f"brew services stop {svc}", None
    else:
        cmd, undo_cmd = f"systemctl start {svc}", f"systemctl stop {svc}"
    note = " (print-only on macOS)" if _macos() else ""
    return _fix_step(
        cmd, f"starts the {svc} service (changes system state){note}",
        f"{svc} is running and the expected port accepts TCP connections",
        f"{undo_cmd} (or return the service to its previous state)", True,
        action=action, service=svc)


def _restart_service_fix(service: str | None = None) -> dict:
    svc = _svc(service)
    action = "restart_service"
    if _windows():
        cmd = f"Restart-Service -Name {svc}"
    elif _macos():
        cmd, action = f"brew services restart {svc}", None
    else:
        cmd = f"systemctl restart {svc}"
    note = " (print-only on macOS)" if _macos() else ""
    return _fix_step(
        cmd, f"restarts the {svc} service (changes system state){note}",
        f"{svc} restarted and the expected port answers",
        f"restart it again or restore the previous state of {svc}", True,
        action=action, service=svc)


def _reload_fix(service: str | None = None, proxy_config: str | None = None) -> dict:
    """Proxy reload: pehle config validate (`nginx -t`), tabhi reload; khud koi file edit nahi karta."""
    svc = _svc(service)
    config_test = f"nginx -t -c \"{proxy_config}\"" if proxy_config else "nginx -t"
    action = "reload_nginx"
    if _windows():
        cmd = f"{config_test}; if ($LASTEXITCODE -eq 0) {{ Restart-Service -Name {svc} }}"
    elif _macos():
        cmd, action = f"{config_test} && nginx -s reload", None
    else:
        cmd = f"{config_test} && systemctl reload {svc}"
    note = " (print-only on macOS)" if _macos() else ""
    return _fix_step(
        cmd, f"reloads {svc} with the updated proxy/certificate config only after '{config_test}' passes{note}",
        f"{config_test} succeeds and {svc} reloads cleanly",
        "restore the previous config/certificate from backup and re-run the same validated reload", True,
        action=action, service=svc, proxy_config=proxy_config or "")


def _cafile_fix(host: str, port, scheme: str = "https") -> dict:
    return _fix_step(
        f"trace --cafile <ca-bundle.pem> {_url_for(host, port, scheme)}",
        "nothing (read-only; tells traceract to trust that CA bundle for this check; TLS verification stays on)",
        "the certificate verifies if the bundle contains the missing root CA",
        "not needed (read-only)", False)


def _certbot_renew_fix() -> dict:
    return _fix_step(
        "certbot renew",
        "renews certificates that are due (writes certificate files under the ACME client's config)",
        "the renewed certificate has a future expiry date and matches the hostname",
        "restore the previous certificate files from backup before reloading", True)


def _certbot_issue_fix(host: str) -> dict:
    return _fix_step(
        f"certbot certonly --cert-name <cert-name> -d {host}",
        f"requests/replaces a certificate whose SAN includes {host} (writes certificate files and CA account data)",
        f"the issued certificate lists {host} in its SAN list",
        "certbot delete --cert-name <cert-name> (or restore the previous certificate from backup)", True)


def _is_loopback(host: str, ips: list[str]) -> bool:
    if (host or "").lower().rstrip(".") == "localhost":
        return True
    for value in [host or "", *ips]:
        try:
            if ipaddress.ip_address(str(value).split("%")[0]).is_loopback:
                return True
        except ValueError:
            continue
    return False


def _connect_step(host: str, port) -> dict:
    if _windows():
        return _step(f"Test-NetConnection {host} -Port {port}",
                     "TcpTestSucceeded tells you whether the port accepts a TCP connection")
    return _step(f"nc -vz -w 5 {host} {port}",
                 "succeeded means the port answers; refused/timed out shows the failure directly")


def _cert_step(host: str, port, show_chain: bool = False) -> dict:
    if _windows():
        return _step(f"curl.exe -v {_url_for(host, port)}",
                     "the TLS error line names expiry, hostname mismatch or untrusted issuer")
    extra = " -showcerts" if show_chain else ""
    return _step(f"openssl s_client -connect {_url_authority(host, port)} -servername {host}{extra} </dev/null",
                 "shows the served certificate" + (" chain" if show_chain else " dates/subject") +
                 " and the Verify return code")


def _curl_step(host: str, port, scheme: str = "https") -> dict:
    cmd = f"{'curl.exe' if _windows() else 'curl'} -vI {_url_for(host, port, scheme)}"
    expect = ("shows the certificate/connection error (or success) from this machine" if scheme == "https"
              else "shows the HTTP response or connection error from this machine")
    return _step(cmd, expect)


def _tcp_evidence(d: dict, port) -> list[str]:
    out = []
    for a in (d.get("attempts") or [])[:4]:
        line = f"tcp {a.get('ip')}:{port} -> {a.get('kind') or 'connected'}"
        if a.get("ms") is not None:
            line += f" in {a['ms']} ms"
        out.append(line)
    return out


def _tls_evidence(d: dict) -> list[str]:
    cert = d.get("cert") or {}
    out = []
    if cert:
        out.append(f"tls: certificate subject {cert.get('subject_cn')} issued by {cert.get('issuer_cn')}, "
                   f"valid until {str(cert.get('not_after', ''))[:10]} (days left: {cert.get('days_left')})")
    if d.get("tls_version"):
        out.append(f"tls: handshake {d['tls_version']} via {d.get('ip', 'unknown IP')}")
    if d.get("public_bundle_ok") is not None:
        out.append(f"tls: public CA bundle verifies the chain: {d['public_bundle_ok']}")
    ve = d.get("verify_error") or {}
    if ve.get("message"):
        out.append(f"tls: verification error {ve.get('kind')}: {ve.get('message')}")
    return out


def _upstream_evidence(upstream: dict | None) -> list[str]:
    if not upstream:
        return []
    target = _url_authority(str(upstream.get("host")), upstream.get("port"))
    if upstream.get("ok"):
        line = f"upstream {target}: TCP connect succeeded"
        if upstream.get("ms") is not None:
            line += f" in {upstream['ms']} ms"
        return [line]
    return [f"upstream {target}: TCP connect failed "
            f"({upstream.get('kind') or 'ERROR'}: {upstream.get('message') or 'no detail'})"]


# ---------------------------------------------------------------- DNS

def _dns(r: LayerResult, ev: list[Evidence], host: str) -> _Finding:
    resolver = ", ".join((r.data or {}).get("resolver", [])) or "the system resolver"
    k = r.error_kind
    if k == "NXDOMAIN":
        return _Finding(
            "Domain does not exist (NXDOMAIN)",
            f"Resolver {resolver} says '{host}' has no DNS records at all: the name is mistyped, the domain "
            "expired or was never registered, or the record was deleted.",
            "high", [],
            ["Check the spelling and that the domain is registered",
             f"Rule out a resolver-specific block: {_dns_cmd(host, '8.8.8.8')}",
             "If it is yours: check the registrar status and the DNS zone"])
    if k == "SERVFAIL":
        return _Finding(
            "Resolver could not get a valid answer (SERVFAIL)",
            "The resolver tried and failed. Usual causes: the authoritative nameservers are broken or "
            "unreachable, or DNSSEC validation failed (bad signature, or a DS record at the registrar that no "
            "longer matches). Resolvers that skip DNSSEC may still resolve the name.",
            "medium", [],
            [f"Compare resolvers: {_dns_cmd(host, '8.8.8.8')}  and  {_dns_cmd(host, '1.1.1.1')}",
             f"Walk the delegation: {_dns_walk(host)}"])
    if k == "TIMEOUT":
        return _Finding(
            "DNS resolver did not answer in time",
            f"Neither lookup got a reply from {resolver}: resolver down or overloaded, a firewall blocking "
            "port 53, or no working internet connection.",
            "medium", [],
            ["Check your internet connection", f"Try another resolver: {_dns_cmd('<host>', '1.1.1.1')}",
             "Retry with a larger --timeout"])
    if k == "NODATA":
        return _Finding(
            "Name exists but has no address records",
            f"'{host}' exists in DNS but has no A or AAAA record: it may only carry MX/TXT records, or it is a "
            "CNAME whose target has no addresses.",
            "high", [], [f"Look at all its records: {_dns_records('<host>')}"])
    if k == "NO_RESOLVER":
        return _Finding("No DNS resolver configured", "This machine has no DNS server configured.", "high", [],
                        ["Check the DNS settings of your network adapter"])
    return _Finding(f"DNS lookup failed ({k})", r.error or "", "low", [], ["Retry, or compare with another resolver"])


# ---------------------------------------------------------------- TCP

def _tcp(r: LayerResult, ev: list[Evidence], host: str, service: str | None = None,
         proxy_config: str | None = None) -> _Finding:
    d = r.data or {}
    port = d.get("port", "?")
    attempts = d.get("attempts", [])
    ips = [a["ip"] for a in attempts]
    k = r.error_kind
    fw = [_cite(e) for e in ev if e.component == "firewall"]
    if k == "REFUSED":
        loop = _is_loopback(host, ips)
        bind_check = ("Is the service running and listening on this port?"
                      if loop else "Is the service running and bound to this port (not only to 127.0.0.1)?")
        bind_cause = (f"No process is listening on port {port} (service stopped or crashed)" if loop
                      else f"No process is listening on port {port} (service stopped, crashed, or bound only to 127.0.0.1)")
        return _Finding(
            f"Port {port} refused the connection (RST)",
            f"Every IP answered with a reset: the host is reachable but nothing listens on port {port}, or a "
            "firewall is actively rejecting. Those two look identical from outside.",
            "high", fw,
            [bind_check,
             "Right port? https defaults to 443 and http to 80", "Look for firewall REJECT rules"],
            evidence=_tcp_evidence(d, port),
            likely_causes=[
                bind_cause,
                "A firewall or security group is rejecting with RST instead of silently dropping",
                "The URL uses the wrong port or scheme"],
            next_steps=[_listen_step(port), _connect_step(host, port)],
            fix_steps=[_start_service_fix(service)],
            verify_expect="TCP shows OK")
    if k == "TIMEOUT":
        private = bool(ips) and all(ipaddress.ip_address(i).is_private for i in ips)
        extra = (" These are private addresses (RFC 1918): unreachable unless you are on that network or VPN."
                 if private else "")
        causes = [
            "A firewall, security group or ACL is silently dropping SYN packets",
            "The host is down, the IP is wrong, or the route goes into a blackhole",
            "A slow path needs a larger --timeout"]
        if private:
            causes.append("The address is private (RFC 1918): it may need VPN or on-network access")
        return _Finding(
            f"No reply from port {port} (timeout)",
            "SYN packets got no answer within the timeout. Most often a firewall, security group or ACL silently "
            "dropping them; equally possible: host down, wrong IP, or a routing blackhole. A timeout cannot tell "
            "these apart, so the firewall explanation is a guess." + extra,
            "low", fw,
            ["Try from another network (phone hotspot) to see if it is specific to your path",
             "Cloud host? Check the security group / NSG / VPC firewall for this port",
             "Slow path? Retry with --timeout 20", f"{_trace_cmd('<ip>')} shows where packets stop"],
            evidence=_tcp_evidence(d, port),
            likely_causes=causes,
            # Cause unknown (low confidence): koi fix guess nahi, sirf read-only diagnostics.
            next_steps=[],
            fix_steps=[_diag_step(_connect_step(host, port)),
                       _diag_step(_step(_trace_cmd(host),
                                        "hops that stop answering show where packets are dropped"))],
            verify_expect="TCP shows OK")
    if k == "UNREACHABLE":
        v6 = " An IPv6 address without working IPv6 connectivity gives exactly this." if any(":" in i for i in ips) else ""
        return _Finding(
            "Network says the destination is unreachable",
            "An ICMP unreachable or routing error came back: no route to the IP (wrong network, VPN down) or a "
            "REJECT rule that answers with ICMP." + v6,
            "medium", fw, ["Check VPN / routing", _trace_cmd("<ip>"),
                           "Try the IPv4 address only if IPv6 is the failing one"])
    if k == "MIXED":
        per = ", ".join(f"{a['ip']}={a.get('kind') or 'ok'}" for a in attempts)
        return _Finding("Different failures on different IPs", f"Per IP: {per}. Check each address separately.",
                        "medium", fw, ["Test each IP on its own (curl --resolve or http://<ip>:port)"])
    if k == "NO_ADDRESS":
        return _Finding("Nothing to connect to", "DNS returned no usable address.", "high", [], [])
    return _Finding(f"TCP connect failed ({k})", r.error or "", "low", fw, ["Retry with a larger --timeout"])


# ---------------------------------------------------------------- TLS

def _tls(r: LayerResult, ev: list[Evidence], host: str, port: int = 443, service: str | None = None,
         proxy_config: str | None = None) -> _Finding:
    d = r.data or {}
    cert = d.get("cert") or {}
    k = r.error_kind
    ip = d.get("ip", "this IP")
    several = [f"This ran against {ip} only. If the site has several IPs, check each one's certificate"]
    if k == "CERT_EXPIRED":
        days = abs(cert.get("days_left", 0))
        return _Finding(
            f"Certificate expired {days} days ago",
            f"The server presented a certificate for {cert.get('subject_cn')} that expired on "
            f"{str(cert.get('not_after', ''))[:10]}. The handshake itself worked ({d.get('tls_version')}); the "
            "client rejects the certificate. Almost always a missed renewal: broken auto-renew job, a stale cert "
            "deployed, or one old server among several.",
            "high", [], ["Renew and redeploy, then reload the web server / load balancer",
                         "Check the renewal job logs (certbot, ACM, cron)"] + several,
            evidence=_tls_evidence(d),
            likely_causes=[
                "Certificate renewal failed or was not deployed",
                "An old certificate is still served by one server behind a load balancer",
                f"This probe checked {ip} only; other IPs of the host may differ"],
            next_steps=[_cert_step(host, port), _curl_step(host, port)],
            fix_steps=[_certbot_renew_fix(), _reload_fix(service, proxy_config)],
            verify_expect="the certificate verifies")
    if k == "CERT_NOT_YET_VALID":
        return _Finding(
            "Certificate is not valid yet",
            f"It becomes valid on {str(cert.get('not_before', ''))[:10]}. Either the certificate was issued with a "
            "future start date, or the clock on this machine (or the server) is wrong.",
            "medium", [], ["Check this machine's date and time", "Check the server's clock (NTP)"])
    if k == "HOSTNAME_MISMATCH":
        names = ", ".join((cert.get("san_dns") or []) + (cert.get("san_ip") or [])[:3]) or "(no SAN)"
        return _Finding(
            "Certificate is not valid for this hostname",
            f"The certificate covers: {names}. It does not cover '{host}'. Typical causes: wrong certificate on "
            "that server or vhost, DNS pointing at the wrong server, a missing default vhost / SNI, or a wildcard "
            "that is one level too shallow (*.a.com does not cover x.y.a.com).",
            "high", [], ["Compare the SAN list with the hostname you typed",
                         "Is DNS pointing at the right server?", "Check the vhost / SNI configuration"] + several,
            evidence=_tls_evidence(d) + [f"tls: SANs cover {names}; target host is '{host}'"],
            likely_causes=[
                f"The certificate does not include '{host}' in its SAN list",
                "Wrong certificate for this virtual host, or a missing default vhost / SNI configuration",
                "DNS points at a server serving a different site",
                "The wildcard is too shallow (*.a.com does not cover x.y.a.com)"],
            next_steps=[_cert_step(host, port), _curl_step(host, port)],
            fix_steps=[_certbot_issue_fix(host), _reload_fix(service, proxy_config)],
            verify_expect="the certificate verifies")
    if k == "SELF_SIGNED":
        return _Finding(
            "Certificate is self-signed",
            "The certificate signed itself: no trusted authority vouches for it. Normal for dev servers and "
            "devices, wrong on a public site.",
            "high", [], ["Install a certificate from a public CA (Let's Encrypt is free)",
                         "Dev server? Trust it explicitly instead of disabling checks"],
            evidence=_tls_evidence(d),
            likely_causes=[
                "The server uses a self-signed certificate (common on dev/test servers)",
                "No public or corporate CA issued the certificate"],
            next_steps=[_cert_step(host, port, show_chain=True), _curl_step(host, port)],
            fix_steps=[_cafile_fix(host, port), _certbot_issue_fix(host),
                       _reload_fix(service, proxy_config)],
            verify_expect="the certificate verifies")
    if k == "SELF_SIGNED_IN_CHAIN":
        return _Finding(
            "Certificate chain ends at an untrusted root",
            f"The issuer is '{cert.get('issuer_cn')}', whose root is not in this machine's trust store: a private "
            "or corporate CA, or a TLS-intercepting proxy on this network.",
            "high", [], ["Corporate network? Your IT may need you to install their root CA",
                         "Compare with a phone hotspot: if it passes there, something on your network intercepts TLS"],
            evidence=_tls_evidence(d),
            likely_causes=[
                "The chain ends at a private/corporate root CA that is not in this machine's trust store",
                "A TLS-inspecting proxy on this network is replacing the certificate"],
            next_steps=[_cert_step(host, port, show_chain=True), _curl_step(host, port)],
            fix_steps=[_cafile_fix(host, port), _reload_fix(service, proxy_config)],
            verify_expect="the certificate verifies")
    if k == "UNTRUSTED_ISSUER":
        if d.get("public_bundle_ok") is True:
            # C1: public bundle se chain ban gayi -> problem is machine ke trust store ki hai, cert ki nahi.
            return _Finding(
                "TLS verification failed for this client (chain valid with the public bundle)",
                f"The certificate does chain to a publicly trusted root (issuer: {cert.get('issuer_cn')}), so the "
                "server probably sends a complete chain. What failed is this machine's own trust store: the Windows "
                "certificate store / system CA bundle could not build the same chain (outdated store, a "
                "TLS-inspecting proxy, or an enterprise root CA that is missing). A browser on this machine may "
                "still work.",
                "medium", [],
                ["Compare with a browser on this machine",
                 "Pass the CA bundle explicitly: trace --cafile <ca-bundle.pem> <url>",
                 "Corporate network? Ask IT for the missing root CA"],
                evidence=_tls_evidence(d),
                likely_causes=[
                    "This machine's trust store cannot build the chain that the public bundle accepts",
                    "An outdated trust store, a TLS-inspecting proxy, or a missing enterprise root CA"],
                next_steps=[_curl_step(host, port), _cert_step(host, port, show_chain=True)],
                fix_steps=[_cafile_fix(host, port)],
                verify_expect="the certificate verifies")
        bundle_note = (" A public CA bundle also could not verify it, which points at the served chain (for "
                       "example a missing intermediate) rather than only at this machine's store."
                       if d.get("public_bundle_ok") is False else "")
        return _Finding(
            "TLS verification failed for this client",
            f"The chain to a trusted root could not be built (issuer: {cert.get('issuer_cn')}). Two causes look "
            "identical here: an issuer this machine does not trust, or a server that forgot to send its "
            "intermediate certificate. Browsers often hide the second one (they fetch intermediates); curl and "
            "Python do not." + bundle_note,
            "medium", [], ["openssl s_client -connect <host>:443 -showcerts  shows the chain the server really sends",
                           "Compare with a browser on this machine",
                           "Private/corporate CA? Pass it explicitly: trace --cafile <ca-bundle.pem> <url>",
                           "Or run https://www.ssllabs.com/ssltest/"],
            evidence=_tls_evidence(d),
            likely_causes=[
                "The server does not send the full intermediate certificate chain",
                "The certificate is from a private/corporate CA or self-signed, and not trusted by this machine",
                "A TLS-inspecting proxy or an outdated trust store is on this network/machine"],
            # Missing intermediate vs private CA yahan alag nahi ho sakte: koi fix guess nahi, diagnostics only.
            next_steps=[],
            fix_steps=[_diag_step(_cert_step(host, port, show_chain=True)),
                       _diag_step(_curl_step(host, port))],
            verify_expect="the certificate verifies")
    if k == "CERT_REVOKED":
        return _Finding("Certificate was revoked", "The issuing CA revoked this certificate.", "high", [],
                        ["Replace the certificate"])
    if k == "HANDSHAKE_FAILED":
        return _Finding(
            "TLS handshake failed",
            f"The port is open but the handshake did not complete ({r.error}). Common causes: this port does not "
            "speak TLS (plain HTTP on 443?), a TLS version or cipher mismatch, or a middlebox interfering.",
            "medium", [], ["Does http:// work on this port?", "Check the server's TLS versions and ciphers"])
    if k == "RESET":
        return _Finding(
            "Connection reset during the TLS handshake",
            "Something killed the connection right after the ClientHello: a firewall or DPI box filtering by "
            "SNI or TLS version, or a crashing / overloaded server. The cause cannot be told from here.",
            "low", [], ["Try another network", "Try a different hostname on the same IP"])
    if k == "TIMEOUT":
        return _Finding(
            "TLS handshake stalled",
            "TCP connected but the server never finished the handshake in time: overloaded or hung server, a "
            "firewall holding connections, or just a very slow path.",
            "low", [], ["Retry with --timeout 20 (slow paths show up as this)", "Compare with another network"])
    if k == "VERIFY_INCONCLUSIVE":
        return _Finding(
            "Certificate fetched, but the verification step could not finish",
            "The certificate details above are real, but the second (verifying) connection failed twice for "
            "network reasons. This is NOT a certificate verdict.",
            "low", [], ["Retry, ideally with --timeout 20"])
    if k == "BAD_CAFILE":
        # C1: user ki di hui CA file hi load nahi hui -- ye site ke cert ka verdict nahi hai.
        return _Finding(
            "The CA bundle given with --cafile could not be used",
            "TLS verification never ran: the file is missing, empty, or not a PEM bundle of CA certificates. "
            "That is an input problem on this machine, not a verdict about the site's certificate.",
            "high", [],
            ["Pass a PEM bundle (BEGIN CERTIFICATE), e.g. the corporate root CA exported from a browser",
             "Or drop --cafile to use this machine's trust store"])
    if k == "NO_CONNECTION":
        return _Finding("No connection to run TLS on", "TCP did not connect.", "high", [], [])
    return _Finding(f"TLS failed ({k})", r.error or "", "low", [], ["Retry with a larger --timeout"])


# ---------------------------------------------------------------- HTTP

# Cloudflare-generated origin errors (520-526): the Cloudflare -> origin leg failed, not the visitor -> Cloudflare leg.
# Source: developers.cloudflare.com 5xx error docs (+ the timeouts table on the HTTP/2-to-origin page), checked 2026-12-10.
# (headline, what-it-means, checks, confidence-when-Cloudflare-is-detected)
_CF_52X = {
    520: ("Cloudflare got an empty or unexpected response from the origin",
          "The origin accepted the connection but sent something Cloudflare could not use: for example oversized "
          "headers, or a connection closed early (app crash, process restart).",
          ["Check the origin's error log around this request: crash, restart, header size limits"], "medium"),
    521: ("Cloudflare could not connect to the origin: connection refused",
          "The origin refused Cloudflare's connection: the web server is down or not listening on the port Cloudflare "
          "uses, or a firewall on the origin is rejecting Cloudflare's IP addresses.",
          ["Is the web server running and listening on the port your SSL mode uses (typically 80 for Flexible, "
           "443 for Full/Full strict)?",
           "Allow Cloudflare's published IP ranges (cloudflare.com/ips) in the origin firewall / security group"], "high"),
    522: ("Cloudflare could not open a TCP connection to the origin: timed out",
          "The SYN sent to the origin went unanswered (Cloudflare's docs give a TCP handshake timeout of about 19 "
          "seconds). Usual causes: a firewall or security group that does not allow Cloudflare's IP ranges, a wrong "
          "origin IP in Cloudflare DNS, or an origin that is down or overloaded.",
          ["Origin firewall / security group must allow Cloudflare's IP ranges on the origin port",
           "Is the origin listening on the expected port, and is the IP in the Cloudflare DNS record the real origin IP?"],
          "high"),
    523: ("Cloudflare cannot reach the origin",
          "Typical cause: the origin's IP changed but the Cloudflare DNS record was not updated. It can also be a "
          "network problem between Cloudflare and the origin.",
          ["Compare the A/AAAA record in Cloudflare DNS with the origin's actual public IP"], "high"),
    524: ("Cloudflare connected to the origin, but it did not answer in time",
          "A TCP connection worked, so this is a slow request, not a network block. Cloudflare's docs give a default "
          "read timeout of roughly two minutes for this error (the exact figure differs between docs pages and plans).",
          ["Find the slow request in the origin's logs (long query, heavy job)",
           "Move long work to a background job, or raise origin-side timeouts where that makes sense"], "high"),
    525: ("The TLS handshake between Cloudflare and the origin failed",
          "Cloudflare's SSL mode (Full or Full strict) connects to the origin over HTTPS, but the handshake failed: "
          "no working TLS on the origin, or a network or certificate problem there.",
          ["Does the origin serve TLS on 443 with a certificate and compatible TLS versions/ciphers?",
           "No certificate on the origin yet? Install one (a Cloudflare Origin CA certificate works with Full strict), "
           "or choose the SSL mode deliberately"], "high"),
    526: ("Cloudflare does not accept the origin's certificate",
          "The certificate on the origin is not valid under the current SSL mode (Full strict needs a valid, "
          "unexpired certificate that matches the hostname).",
          ["Check the origin certificate's expiry, hostname and chain"], "high"),
}

_CF_LOOP_WHY = (" Cloudflare is in the path. Its documentation lists these causes: SSL mode Flexible (Cloudflare talks "
                "plain HTTP to the origin) while the origin redirects HTTP to HTTPS; SSL mode Full/Full strict while "
                "the origin redirects HTTPS to HTTP; 'Always Use HTTPS' or HSTS fighting the origin's own redirects; "
                "or conflicting redirect rules.")
_CF_LOOP_CHECKS = [
    "Cloudflare SSL/TLS mode: Flexible + an HTTPS redirect at the origin makes a loop. Use Full (strict) (needs a "
    "certificate on the origin) or remove the origin's redirect",
    "Compare 'Always Use HTTPS' and Redirect/Page Rules with the origin's own redirects"]


def _cloudflare_52x(status: int, ev: list[Evidence], edges: list[str]) -> _Finding:
    headline, what, checks, conf_seen = _CF_52X[status]
    seen = "cloudflare" in edges
    why = (f"HTTP {status} is an error Cloudflare itself generates for the leg between Cloudflare and your origin; "
           f"it says nothing about the visitor's side. {what}")
    if not seen:
        why += (" No Cloudflare headers were detected in this response, so the attribution to Cloudflare rests on "
                "the status code alone.")
    conf = conf_seen if seen else ("medium" if conf_seen == "high" else "low")
    if seen and not _live(ev, "cloudflare"):
        # Cloudflare sirf docs-only rule se pakda gaya: attribution 'high' nahi ho sakti
        conf = "medium" if conf == "high" else conf
        why += " The Cloudflare detection itself rests only on rules not yet seen live, so confidence is capped at medium."
    isolate = ("Isolate it: bypass Cloudflare and talk to the origin directly, e.g. "
               f"{_curl('-vk --resolve <your-host>:443:<origin-ip>')} https://<your-host>/")
    return _Finding(headline, why, conf, _edge_cites(ev, ["cloudflare"]) if seen else [],
                    checks + [isolate, "Look this request up by its Ray ID (the cf-ray header) in Cloudflare's logs"])


def _http_status(status: int, reason: str, ev: list[Evidence], upstream: dict | None = None,
                 host: str = "the host", port: int = 443, scheme: str = "https",
                 service: str | None = None, proxy_config: str | None = None) -> _Finding:
    block = [e for e in ev if e.role == "waf" and e.signal.startswith("body matches")]
    edges = _edges(ev)
    via = f" via {', '.join(edges)}" if edges else ""
    ua = ("This tool sends the User-Agent 'traceract/0.1' and has no browser fingerprint: some WAFs block "
          "that while letting a browser through.")
    if status in _CF_52X:
        return _cloudflare_52x(status, ev, edges)
    if status >= 400 and block:
        live_block = [x for x in block if x.seen == "live"]
        e = (live_block or block)[0]
        # Confidence evidence se upar nahi jaati: jo block-page rule asli block page pe dekha nahi gaya (seen: docs),
        # uske bharose verdict 'high' nahi ho sakta.
        conf = "high" if live_block else "medium"
        cap = ("" if live_block else
               f" This block-page rule has not been seen on a real {e.component} block page yet (seen: docs), "
               "so confidence is capped at medium.")
        return _Finding(
            f"Blocked by {e.component} (block page recognised)",
            f"HTTP {status}, and the response body matches {e.component}'s block page: the security layer refused "
            f"the request instead of the origin. {ua}{cap}",
            conf, [_cite(x) for x in block[:2]],
            ["Open the URL in a browser: if it loads there, your tool's UA/IP is what was flagged",
             "The block page usually shows a ray/reference ID: give it to the site owner"])
    if status == 403:
        if edges:
            return _Finding(
                f"403 Forbidden, returned{via}",
                f"A CDN/WAF ({', '.join(edges)}) is in the path but no block page was recognised. The 403 may come "
                "from that edge (WAF rule, bot protection, geo/IP rule) or from the origin (ACL, auth). Headers "
                f"alone cannot separate the two. {ua}",
                "low", _edge_cites(ev, edges),
                ["Compare with a browser", "Read the response body in --report (hops[].body_snippet)"])
        return _Finding(
            "403 Forbidden",
            "The server refused access: permissions, an IP/geo rule, missing authentication, or an unidentified "
            "WAF. No CDN/WAF signature matched, which does not prove there is none. " + ua,
            "low", [], ["Compare with a browser", "Read the body in --report"])
    if status == 401:
        return _Finding("Authentication required (401)", "The server wants credentials this tool does not send.",
                        "high", [], ["Expected for protected pages: test a public URL instead"])
    if status == 404:
        return _Finding("Not found (404)",
                        "The server that answered has nothing at this path. This tool cannot tell whether it is "
                        "the origin or an edge default page.", "high", [], ["Check the path (case, trailing slash)"])
    if status == 429:
        return _Finding(f"Rate limited (429){via}",
                        "Too many requests from this IP. Enforced by the origin or by an edge/WAF.",
                        "high", _edge_cites(ev, edges), ["Wait, then retry once"])
    if status == 502:
        base_evidence = ([f"http: response {status} {reason or 'Bad Gateway'}".strip()]
                         + _edge_cites(ev, edges) + _upstream_evidence(upstream))
        if upstream:
            up = upstream
            up_host = str(up.get("host"))
            up_port = up.get("port")
            up_target = _url_authority(up_host, up_port)
            reason_txt = f"{up.get('kind') or 'ERROR'}: {up.get('message') or 'no detail'}"
            up_steps = [_listen_step(up_port), _service_step(service), _logs_step("service/app", service),
                        _upstream_config_step(up_host, up_port, proxy_config)]
            if up.get("ok"):
                where = f" at {', '.join(edges)}" if edges else ""
                return _Finding(
                    f"Bad gateway (502){where}: upstream {up_target} is reachable",
                    f"HTTP 502 was returned{where}. The TCP probe to upstream {up_target} succeeded, so a "
                    "network/firewall problem reaching that address is unlikely. The 502 is likely from the "
                    "application behind the proxy (crash, bad HTTP reply, wrong Host/SNI), or the proxy is "
                    "configured to a different upstream address. Check the proxy's configured upstream address "
                    "and the app's logs.",
                    "medium", _edge_cites(ev, edges),
                    ["Check the proxy's configured upstream address",
                     "Check the app service and its logs"],
                    evidence=base_evidence,
                    likely_causes=[
                        f"Upstream {up_target} accepted a TCP connection, so a network/firewall failure to that "
                        "address is unlikely",
                        f"The proxy may be configured to a different upstream address/port than {up_target}",
                        "The app behind the proxy failed while handling the request (crash, restart, bad HTTP "
                        "reply, wrong Host/SNI)"],
                    next_steps=up_steps,
                    fix_steps=[_reload_fix(service, proxy_config)],
                    verify_expect="HTTP no longer returns 502 and the --upstream probe connects")
            where = f" at {', '.join(edges)}" if edges else ""
            return _Finding(
                f"Upstream {up_target} is unreachable ({reason_txt})",
                f"HTTP 502 was returned{where}. The TCP probe to upstream {up_target} failed for certain "
                f"({reason_txt}), but it is only likely to be the cause of the 502: this tool has not confirmed "
                f"that the proxy is configured to use {up_target}. Check whether anything is listening on "
                f"{up_target}, then the service, its logs, and the proxy's configured upstream address.",
                "medium", _edge_cites(ev, edges),
                ["Check whether the service is listening on the upstream port",
                 "Check the proxy's configured upstream address"],
                evidence=base_evidence,
                likely_causes=[
                    f"Certain: the TCP probe to upstream {up_target} failed ({reason_txt})",
                    f"Likely cause of the 502: the proxy uses {up_target} as its upstream and cannot reach it; "
                    "not confirmed because the proxy's configured upstream address was not checked",
                    "Other possibility: the backend is down/on the wrong port, or the proxy points at a "
                    "different upstream address"],
                next_steps=up_steps,
                fix_steps=[_start_service_fix(service)],
                verify_expect="HTTP no longer returns 502 and the --upstream probe connects")
        up_causes = ["The upstream/backend service is down, crashed, or not listening on the configured port",
                     "The proxy points at the wrong upstream host/port or protocol (HTTP vs HTTPS)"]
        diag_steps = [_diag_step(_step(
            f"trace --upstream <backend-host>:<backend-port> {_url_for(host, port, scheme)}",
            "adds a TCP reachability line for the backend from this server")),
            _diag_step(_logs_step("proxy", service))]
        if not edges:
            return _Finding(
                "Bad gateway (502), but no proxy was identified",
                "By definition a gateway or proxy sends 502 when its upstream failed. Here no proxy/CDN signature "
                "matched, and some servers emit 502 themselves (an application error, or a test endpoint such as "
                "httpbin's /status/502 that does it on purpose). So whether a hidden proxy exists, or this is the "
                "origin speaking, is unconfirmed.",
                "low", [], ["Compare with a browser", "If you run the server: check the app and any proxy in front"],
                evidence=base_evidence,
                likely_causes=(["No proxy/CDN was identified; the origin app may send 502 itself, or a hidden "
                                "proxy is in front"] + up_causes),
                next_steps=[],
                fix_steps=diag_steps + [_diag_step(_curl_step(host, port, scheme))],
                verify_expect="HTTP no longer returns 502 and the --upstream probe connects")
        return _Finding(
            f"Bad gateway (502) at {', '.join(edges)}: the origin gave it a bad reply",
            f"{', '.join(edges)} answered, but its upstream returned an invalid reply or closed the connection. "
            "The edge is alive; the problem is behind it: origin crashed, wrong origin port/protocol, or a TLS "
            "mismatch between edge and origin.",
            "medium", _edge_cites(ev, edges), ["Check the origin service and its logs",
                                               "Check the edge-to-origin protocol and port"],
            evidence=base_evidence,
            likely_causes=up_causes + ["The edge is alive; the failure is on the leg behind it"],
            next_steps=[],
            fix_steps=diag_steps + [_diag_step(_curl_step(host, port, scheme))],
            verify_expect="HTTP no longer returns 502 and the --upstream probe connects")
    if status == 503:
        return _Finding(
            f"Service unavailable (503){via}",
            "Origin overloaded, down for maintenance, or no healthy backend behind a load balancer / edge.",
            "medium", _edge_cites(ev, edges), ["Check backend health checks", "Retry later"])
    if status == 504:
        who = ", ".join(edges) if edges else "a gateway"
        return _Finding(
            f"Gateway timeout (504) at {who}",
            "A proxy/edge reached for the origin but got no answer in time: slow or hung origin, or the edge "
            "cannot reach it (firewall between them)." + ("" if edges else " No proxy was identified, so this "
                                                          "is the status code's meaning, not a confirmed path."),
            "medium" if edges else "low", _edge_cites(ev, edges),
            ["Check the origin's response time and logs", "Can the edge's IP ranges reach the origin?"])
    if status == 500:
        return _Finding("Server error (500)",
                        "An application error on the server that answered (origin app, or a proxy generating it).",
                        "medium", _edge_cites(ev, edges), ["Check the application logs"])
    if status >= 500:
        return _Finding(f"Server error ({status} {reason})", "The server side failed to handle the request.",
                        "medium", _edge_cites(ev, edges), ["Check the origin logs"])
    return _Finding(f"Request rejected ({status} {reason})",
                    "A 4xx means the server understood but refused this request. 400/406 are sometimes produced by "
                    "WAFs for unusual requests.", "medium", _edge_cites(ev, edges), ["Compare with a browser"])


def _http(r: LayerResult, ev: list[Evidence], host: str, upstream: dict | None = None,
          port: int = 443, scheme: str = "https", service: str | None = None,
          proxy_config: str | None = None) -> _Finding:
    k = r.error_kind or ""
    edges = _edges(ev)
    # C11: failed hop pehla bhi ho sakta hai. "redirect target" tabhi likho jab pehle hop ka jawab aa chuka ho.
    hops = (r.data or {}).get("hops") or []
    after_redirect = len(hops) > 1
    edge_txt = (f" A CDN/WAF ({', '.join(edges)}) was identified earlier, so the stall may sit between that edge "
                "and the origin." if edges else "")
    if after_redirect:
        edge_txt = edge_txt or " The first hop answered; the redirect target is a different connection."
    if k.startswith("HTTP_") and k[5:].isdigit():
        hop = _last_hop(r)
        return _http_status(int(k[5:]), (hop or {}).get("reason", ""), ev,
                            upstream=upstream, host=host, port=port, scheme=scheme,
                            service=service, proxy_config=proxy_config)
    if k == "TIMEOUT":
        if after_redirect:
            return _Finding(
                "Redirect target did not answer (timeout)",
                "The first hop answered, but the redirect target accepted the connection and then sent no HTTP "
                "response headers in time: slow or hung origin, an overloaded server, or an edge/WAF holding the "
                "request." + edge_txt,
                "low", _edge_cites(ev, edges),
                ["Check the redirect target's URL in the hop list", "Retry with --timeout 20",
                 f"Compare with {_curl()}"])
        return _Finding(
            "Connected, but no HTTP response (timeout)",
            "The server accepted the connection and TLS worked, but sent no response headers in time: slow or hung "
            "origin, an overloaded server, or an edge/WAF holding the request." + edge_txt,
            "low", _edge_cites(ev, edges), ["Retry with --timeout 20", f"Compare with {_curl()}"])
    if k == "RESET":
        if after_redirect:
            return _Finding(
                "Redirect target reset the connection",
                "The first hop answered, then the redirect target killed the connection while the HTTP request was "
                "being sent: a WAF or proxy rule, a server crash, or request header/size limits there." + edge_txt,
                "low", _edge_cites(ev, edges), ["Check the redirect target's URL", "Compare with a browser",
                                                "Check server/proxy logs"])
        return _Finding(
            "Connection reset while sending the HTTP request",
            "The handshake succeeded, then the connection was killed: a WAF or proxy rule, a server crash, or "
            "request header/size limits." + edge_txt,
            "low", _edge_cites(ev, edges), ["Compare with a browser", "Check server/proxy logs"])
    if k == "EMPTY_RESPONSE":
        if after_redirect:
            return _Finding(
                "Redirect target closed the connection without answering",
                "The first hop answered, then the redirect target sent no reply: a crash there, an upstream that "
                "hung up, or a WAF dropping the request silently." + edge_txt,
                "low", _edge_cites(ev, edges), ["Check the redirect target's URL", "Check server logs",
                                                "Compare with a browser"])
        return _Finding(
            "Server closed the connection without answering",
            "Request sent, connection closed, no reply: server crash, an upstream that hung up, or a WAF "
            "dropping the request silently." + edge_txt,
            "low", _edge_cites(ev, edges), ["Check server logs", "Compare with a browser"])
    if k == "BAD_RESPONSE":
        return _Finding(
            "Server sent something that is not valid HTTP",
            "Possibly a different protocol on this port. Note this tool speaks HTTP/1.1 only (no HTTP/2 or 3).",
            "medium", [], [f"{_curl()} shows the raw reply"])
    if k == "REDIRECT_LOOP":
        hops = [h["url"] for h in (r.data or {}).get("hops", []) if "url" in h]
        return _Finding(
            "Redirect loop",
            "The redirects lead back to a URL already visited: " + " -> ".join(hops[-4:]) +
            ". Typical cause: an http/https or www/non-www rule fighting a proxy that hides the original scheme."
            + (_CF_LOOP_WHY if "cloudflare" in edges else ""),
            "high", _edge_cites(ev, ["cloudflare"]) if "cloudflare" in edges else [],
            (_CF_LOOP_CHECKS if "cloudflare" in edges else [])
            + ["Check the redirect rules at the origin and at the edge (SSL mode / forwarded proto)"])
    if k == "TOO_MANY_REDIRECTS":
        return _Finding("Too many redirects",
                        "More than 10 hops without reaching a final page."
                        + (_CF_LOOP_WHY if "cloudflare" in edges else ""),
                        "high", _edge_cites(ev, ["cloudflare"]) if "cloudflare" in edges else [],
                        (_CF_LOOP_CHECKS if "cloudflare" in edges else []) + ["Look at the hop list above for the pattern"])
    if k == "BAD_REDIRECT":
        hops = (r.data or {}).get("hops") or []
        bad_hop = next((h for h in reversed(hops) if h.get("error") == "BAD_REDIRECT"), None) or {}
        bad = bad_hop.get("url")
        detail = bad_hop.get("message") or (r.error or "")
        stopped = f"The redirect chain stopped at {bad}." if bad else "The redirect chain stopped."
        return _Finding(
            "Redirect cannot be followed",
            f"{stopped} {detail}. A server or a proxy on the path sent a `Location` this tool cannot follow: "
            "missing, malformed, or not http/https. Browsers may follow or silently repair it, which hides "
            "the problem at the server." + edge_txt,
            "high", [],
            ["Fix the redirect target (`Location` header) at the origin or the edge",
             f"Compare with {_curl()}: it shows the raw `Location` header",
             "If a CDN/WAF is in front, check its redirect rules as well"])
    if k == "UNFOLLOWED_REDIRECT":
        hop = _last_hop(r)
        code_txt = f"{hop['status']} {hop.get('reason', '')}".strip() if hop else "3xx"
        return _Finding(
            "Server sent a redirect that is not followed",
            f"The final response was {code_txt}. This tool only follows 301/302/303/307/308 with a usable "
            "`Location`; 300/304/305/306 are left alone because there is no address to move to (304 also means "
            "no body was sent). A 304 here is odd, because the request has no conditional headers: a cache or "
            "proxy in front may be answering for the origin.",
            "medium", [],
            [f"Repeat with {_curl()}: it also sends no conditional headers",
             "If a cache/CDN is in front, check its caching rules",
             "Open the URL in a browser to see what the server really returns"])
    if k == "DNS_FAIL":
        return _Finding("A redirect points to a name that does not resolve", r.error or "", "high", [],
                        ["Fix the redirect target"])
    if k == "BAD_CAFILE":
        # C1: CA bundle hi load nahi hui -> request bheji hi nahi gayi. Cert ka verdict nahi.
        return _Finding(
            "The CA bundle given with --cafile could not be used",
            "No HTTP request was sent: the TLS context could not be built from the file given with --cafile "
            "(missing, empty, or not a PEM bundle of CA certificates). That is an input problem on this machine, "
            "not a verdict about the site.",
            "high", [], ["Pass a PEM CA bundle (BEGIN CERTIFICATE), or drop --cafile to use this machine's store"])
    if k in ("REFUSED", "UNREACHABLE", "HANDSHAKE_FAILED") or k.startswith(
            ("CERT_", "SELF_SIGNED", "HOSTNAME_", "UNTRUSTED")):
        if after_redirect:
            return _Finding(f"Failed while following a redirect ({k})",
                            (r.error or "") + " The first hop worked; the redirect target did not.",
                            "medium", [], ["Look at the last hop's URL in the output above"])
        return _Finding(f"First hop failed before an HTTP response ({k})",
                        (r.error or "") + " The first connection did not get far enough to receive an HTTP response.",
                        "medium", [], ["Check the URL, port and whether the service is up",
                                       f"Compare with {_curl()}"])
    return _Finding(f"HTTP request failed ({k})", r.error or "", "low", [], [f"Compare with {_curl()}"])


_HANDLERS = {"dns": _dns, "tcp": _tcp, "tls": _tls, "http": _http}


# ---------------------------------------------------------------- entry point

def _strip(results: list[LayerResult]) -> list[dict]:
    by = {r.layer: r for r in results}
    strip = []
    for layer in ORDER:
        r = by.get(layer)
        reason = None
        if r is None:
            state, code = "not run", None
        elif not r.ok:
            state, code = "fail", r.error_kind
        elif (r.data or {}).get("skipped"):
            state, code = "skipped", None
            reason = (r.data or {}).get("reason")     # C3: IP target ka reason "plain http" nahi hai
        else:
            state, code = "ok", None
        strip.append({"layer": layer, "state": state, "code": code, "reason": reason})
    return strip


def _notes(results: list[LayerResult]) -> list[str]:
    notes = []
    for r in results:
        d = r.data or {}
        for w in d.get("warnings", []):
            notes.append(f"{r.layer}: {w}")
        if r.layer == "tls" and r.ok and not d.get("skipped"):
            days = (d.get("cert") or {}).get("days_left")
            if days is not None and 0 <= days <= 14:
                notes.append(f"tls: certificate expires in {days} days "
                             f"({str(d['cert'].get('not_after', ''))[:10]}): renew soon")
    return notes


def _ran_summary(strip: list[dict], redirects: int) -> str:
    """Sirf wahi layers 'ok' likhta hai jo sach mein chali. Skipped aur not-run alag likhta hai."""
    said = {"dns": "DNS resolved", "tcp": "TCP connected", "tls": "TLS verified", "http": "HTTP answered"}
    parts = []
    for s in strip:
        if s["state"] == "ok":
            parts.append(said[s["layer"]] + (f" ({redirects} redirect{'s' if redirects != 1 else ''})"
                                             if s["layer"] == "http" else ""))
        elif s["state"] == "skipped":
            # C3: har skipped layer ka apna reason hota hai (IP target vs plain http).
            reason = s.get("reason") or "not needed on this path"
            parts.append(f"{s['layer'].upper()} skipped: {reason}")
        else:
            parts.append(f"{s['layer'].upper()} not run")
    return ", ".join(parts)


def build_verdict(results: list[LayerResult], evidence: list[Evidence] | None = None,
                  target: Target | None = None, upstream: dict | None = None,
                  command: str | None = None, service: str | None = None,
                  proxy_config: str | None = None) -> Verdict:
    evidence = evidence or []
    host = target.host if target else "the host"
    port = target.port if target else 443
    scheme = target.scheme if target else "https"
    strip = _strip(results)
    notes = _notes(results)

    failed = next((r for r in results if not r.ok), None)
    if failed is None:
        http = next((r for r in results if r.layer == "http"), None)
        hop = _last_hop(http) if http else None
        if hop:
            n = len([h for h in http.data.get("hops", []) if h.get("status") in (301, 302, 303, 307, 308)])
            head = f"All layers OK: final response {hop['status']} {hop.get('reason', '')}".rstrip()
            why = _ran_summary(strip, n) + ". "
        else:
            head = "All layers that ran succeeded"
            why = _ran_summary(strip, 0) + ". "
        names = sorted({e.component for e in evidence if e.role in _EDGE_ROLES})
        if names:
            why += "Components seen on the path: " + ", ".join(names) + "."
        steps = []
        if command:
            steps.append({"label": "Verify:", "command": command,
                          "expect": "ALL GOOD with the same final response"})
        return Verdict(ok=True, strip=strip, headline=head, why=why.strip(), notes=notes, next_steps=steps)

    if failed.layer == "tls":
        finding = _tls(failed, evidence, host, port=port, service=service, proxy_config=proxy_config)
    elif failed.layer == "http":
        finding = _http(failed, evidence, host, upstream=upstream, port=port, scheme=scheme,
                        service=service, proxy_config=proxy_config)
    elif failed.layer == "tcp":
        finding = _tcp(failed, evidence, host, service=service, proxy_config=proxy_config)
    else:
        finding = _HANDLERS.get(failed.layer, _http)(failed, evidence, host)
    steps = list(finding.next_steps)
    if command:
        steps.append({"label": "Verify:", "command": command,
                      "expect": finding.verify_expect or "the same verdict appears again; use this to confirm "
                                                         "after a change"})
    return Verdict(
        ok=False, strip=strip, failed_layer=failed.layer, code=failed.error_kind,
        headline=finding.headline, why=finding.why, confidence=finding.confidence,
        based_on=finding.based_on, next_checks=finding.checks, notes=notes,
        evidence=finding.evidence, likely_causes=finding.likely_causes, next_steps=steps,
        fix_steps=finding.fix_steps)
