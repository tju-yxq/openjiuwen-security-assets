#!/usr/bin/env python3
"""tls-dns-inspector-mcp — Zero-dependency MCP stdio server for TLS certificate, DNS, and HTTPS security diagnostics.

- 100% Python 3.10+ standard library (ssl, socket, ipaddress, urllib.request, datetime).
- Enforces SSRF protection (rejects non-global/private/loopback/link-local IPs on outbound probes).
- No external CLI tools or third-party packages required.
"""

from __future__ import annotations

import argparse
import datetime
import http.server
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SERVER_NAME = "tls-dns-inspector-mcp"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_USER_AGENT = "tls-dns-inspector-mcp/1.0.0 (openJiuwen Agentic Hub)"


def _resolve_and_check_host(host: str, allow_loopback: bool = False) -> tuple[list[str], str | None]:
    host = host.strip().lower().rstrip(".")
    if not host or not _HOST_RE.match(host):
        return [], f"非法主机名：{host!r}"
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return [], f"DNS 解析失败：{host} ({exc})"
    if not infos:
        return [], f"DNS 无解析结果：{host}"

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if not allow_loopback and not ip_obj.is_global:
            return [], f"SSRF 防护拦截：目标 {host} 解析到非公网地址 {ip_obj}"
        if addr not in seen:
            seen.add(addr)
            ips.append(addr)
    return ips, None


def inspect_tls_certificate(host: str, port: int = 443, timeout: float = 10.0) -> dict[str, Any]:
    try:
        port = int(port)
    except (TypeError, ValueError):
        return {"success": False, "error": "port 必须是整数"}
    if not (1 <= port <= 65535):
        return {"success": False, "error": "port 必须在 1-65535 之间"}

    ips, err = _resolve_and_check_host(host)
    if err:
        return {"success": False, "error": err}

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host.strip(), port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host.strip()) as ssock:
                cert = ssock.getpeercert() or {}
                tls_version = ssock.version() or "unknown"
                cipher = ssock.cipher()
    except ssl.SSLCertVerificationError as exc:
        return {"success": False, "error": f"TLS 证书校验失败：{exc}"}
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "error": f"TLS 连接失败：{exc}"}

    not_after_raw = str(cert.get("notAfter") or "")
    not_before_raw = str(cert.get("notBefore") or "")
    days_remaining: int | None = None
    if not_after_raw:
        try:
            exp_dt = datetime.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc
            )
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            days_remaining = int((exp_dt - now_dt).total_seconds() // 86400)
        except ValueError:
            days_remaining = None

    def _flatten_dn(dn_tuple: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        for rdn in dn_tuple or ():
            for k, v in rdn:
                out[str(k)] = str(v)
        return out

    sans = [val for kind, val in (cert.get("subjectAltName") or ()) if kind == "DNS"][:30]
    warnings: list[str] = []
    if tls_version in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
        warnings.append(f"使用过时 TLS 协议版本：{tls_version}")
    if days_remaining is not None:
        if days_remaining < 0:
            warnings.append(f"证书已过期 {-days_remaining} 天")
        elif days_remaining < 30:
            warnings.append(f"证书将在 {days_remaining} 天内过期，建议尽快续期")

    return {
        "success": True,
        "host": host.strip(),
        "port": port,
        "resolved_ips": ips[:10],
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "subject": _flatten_dn(cert.get("subject")),
        "issuer": _flatten_dn(cert.get("issuer")),
        "not_before": not_before_raw,
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "san_count": len(sans),
        "sans": sans,
        "warnings": warnings,
    }


def resolve_dns_records(host: str, include_ptr: bool = False) -> dict[str, Any]:
    host = host.strip().lower().rstrip(".")
    if not host or not _HOST_RE.match(host):
        return {"success": False, "error": f"非法主机名：{host!r}"}
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return {"success": False, "error": f"DNS 解析失败：{host} ({exc})"}

    ipv4: list[str] = []
    ipv6: list[str] = []
    non_global: list[str] = []
    for info in infos:
        addr = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip_obj.version == 4 and addr not in ipv4:
            ipv4.append(addr)
        elif ip_obj.version == 6 and addr not in ipv6:
            ipv6.append(addr)
        if not ip_obj.is_global and addr not in non_global:
            non_global.append(addr)

    ptr: dict[str, str] = {}
    if include_ptr:
        for ip_str in (ipv4 + ipv6)[:3]:
            try:
                ptr[ip_str] = socket.gethostbyaddr(ip_str)[0]
            except OSError:
                ptr[ip_str] = ""

    return {
        "success": True,
        "host": host,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "non_global_ips": non_global,
        "ptr": ptr if include_ptr else None,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def audit_https_endpoint(url: str, timeout: float = 10.0, allow_loopback: bool = False) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return {"success": False, "error": "URL 必须以 http:// 或 https:// 开头并包含合法主机名"}

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    current_url = url.strip()
    chain: list[dict[str, Any]] = []
    final_headers: dict[str, str] = {}
    final_status = 0

    for _ in range(6):
        p = urllib.parse.urlparse(current_url)
        if p.scheme not in {"http", "https"} or not p.hostname:
            return {"success": False, "error": f"重定向目标非法：{current_url}"}
        _, err = _resolve_and_check_host(p.hostname, allow_loopback=allow_loopback)
        if err:
            return {"success": False, "error": err}

        req = urllib.request.Request(current_url, method="HEAD", headers={"User-Agent": _USER_AGENT})
        try:
            with opener.open(req, timeout=timeout) as resp:
                final_status = resp.status
                final_headers = {k.lower(): v for k, v in resp.headers.items()}
                chain.append({"url": current_url, "status": final_status})
                break
        except urllib.error.HTTPError as exc:
            final_status = exc.code
            final_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            chain.append({"url": current_url, "status": final_status})
            loc = final_headers.get("location")
            if final_status in {301, 302, 303, 307, 308} and loc:
                current_url = urllib.parse.urljoin(current_url, loc)
                continue
            break
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "error": f"HTTP 探测失败：{exc}"}

    expected = [
        "strict-transport-security",
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
    ]
    present = {h: final_headers[h] for h in expected if h in final_headers}
    missing = [h for h in expected if h not in final_headers]
    if "x-frame-options" in missing and "frame-ancestors" in final_headers.get("content-security-policy", "").lower():
        missing.remove("x-frame-options")

    return {
        "success": True,
        "final_url": current_url,
        "status_code": final_status,
        "redirect_chain": chain,
        "present_security_headers": present,
        "missing_security_headers": missing,
        "server": final_headers.get("server"),
    }


def audit_pem_certificate_text(pem_text: str) -> dict[str, Any]:
    if not isinstance(pem_text, str) or not pem_text.strip():
        return {"success": False, "error": "pem_text 不能为空"}
    certs = re.findall(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", pem_text)
    has_priv = bool(re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", pem_text))
    issues: list[str] = []
    if not certs:
        issues.append("未检测到标准 PEM 证书块（-----BEGIN CERTIFICATE-----）")
    if has_priv:
        issues.append("高危警告：PEM 文本中包含私钥块，切勿提交到仓库或公开分享！")
    return {
        "success": True,
        "certificate_count": len(certs),
        "contains_private_key": has_priv,
        "valid_public_bundle": bool(certs) and not has_priv,
        "issues": issues,
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "inspect_tls_certificate",
        "description": "Inspect a live HTTPS/TLS server certificate: TLS version, cipher, subject, issuer, SANs, expiry date, and days remaining.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Public hostname (e.g. github.com)"},
                "port": {"type": "integer", "description": "TLS port (default 443)"},
            },
            "required": ["host"],
        },
    },
    {
        "name": "resolve_dns_records",
        "description": "Resolve IPv4/IPv6 DNS records (and optional reverse PTR) for a hostname and detect non-global IPs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Hostname to resolve"},
                "include_ptr": {"type": "boolean", "description": "Also lookup reverse PTR records (default false)"},
            },
            "required": ["host"],
        },
    },
    {
        "name": "audit_https_endpoint",
        "description": "SSRF-safe HTTP/HTTPS redirect chain and security header audit (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public HTTP/HTTPS URL"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "audit_pem_certificate_text",
        "description": "Offline PEM certificate bundle checker (counts certificates and flags accidental private key exposure).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pem_text": {"type": "string", "description": "PEM certificate text"},
            },
            "required": ["pem_text"],
        },
    },
]


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    args = arguments if isinstance(arguments, dict) else {}
    if name == "inspect_tls_certificate":
        return inspect_tls_certificate(str(args.get("host") or ""), int(args.get("port") or 443))
    if name == "resolve_dns_records":
        return resolve_dns_records(str(args.get("host") or ""), bool(args.get("include_ptr", False)))
    if name == "audit_https_endpoint":
        return audit_https_endpoint(str(args.get("url") or ""))
    if name == "audit_pem_certificate_text":
        return audit_pem_certificate_text(str(args.get("pem_text") or ""))
    return {"success": False, "error": f"未知工具：{name}"}


def _handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        res = call_tool(str(params.get("name") or ""), params.get("arguments") or {})
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                "isError": not bool(res.get("success", False)),
            },
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def _serve_stdio() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = _handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def _run_self_test() -> int:
    init_r = _handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_r and init_r["result"]["serverInfo"]["name"] == SERVER_NAME
    list_r = _handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_r and len(list_r["result"]["tools"]) == 4

    # SSRF guard blocks loopback by default
    ssrf = audit_https_endpoint("http://127.0.0.1:80/")
    assert ssrf["success"] is False and "SSRF" in ssrf["error"]

    # Local loopback HTTP header audit check
    class _H(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def log_message(self, fmt, *args):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        ep = audit_https_endpoint(f"http://127.0.0.1:{port}/", allow_loopback=True)
        assert ep["success"] and ep["status_code"] == 200
        assert "strict-transport-security" in ep["present_security_headers"]
        assert "content-security-policy" in ep["missing_security_headers"]
    finally:
        srv.shutdown()
        srv.server_close()

    # Offline PEM check
    pem_ok = audit_pem_certificate_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
    assert pem_ok["success"] and pem_ok["valid_public_bundle"] is True
    pem_bad = audit_pem_certificate_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n-----BEGIN RSA PRIVATE KEY-----\nxxx")
    assert pem_bad["success"] and pem_bad["contains_private_key"] is True

    print("SELF_TEST_PASSED: tls-dns-inspector-mcp 4 tools + SSRF guard + header/PEM audit verified.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="TLS/DNS/HTTPS inspector MCP stdio server")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        return _run_self_test()
    _serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
