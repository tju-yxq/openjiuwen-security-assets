#!/usr/bin/env python3
"""Pure-Python stdlib Burp Suite & HTTP security audit stdio MCP server.

Version: 1.0.0
Command dependency: python3 (Python >= 3.10, standard library only; zero external
software or third-party packages required to start or self-test).
"""

from __future__ import annotations

import argparse
import base64
import difflib
import html
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "burpsuite-http-mcp", "version": "1.0.0"}
DEFAULT_BRIDGE_URL = "http://127.0.0.1:9876"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_INPUT_BYTES = 10 * 1024 * 1024
REQUIRED_SEC_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
)


def _decode_maybe_b64(text: str | None, is_b64: bool) -> str:
    if not text:
        return ""
    if not is_b64:
        return text
    try:
        return base64.b64decode(text.strip()).decode("utf-8", errors="replace")
    except Exception:
        return text


def parse_raw_http(raw: str) -> dict[str, Any]:
    normalized = raw.replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.splitlines()
    first_line = lines[0].strip() if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return {"start_line": first_line, "headers": headers, "body": body}


def audit_http_raw(raw_response: str, raw_request: str = "") -> dict[str, Any]:
    resp = parse_raw_http(raw_response)
    req = parse_raw_http(raw_request) if raw_request.strip() else None
    hdr_map: dict[str, list[str]] = {}
    for k, v in resp["headers"]:
        hdr_map.setdefault(k.lower(), []).append(v)

    findings: list[dict[str, str]] = []
    for h in REQUIRED_SEC_HEADERS:
        if h not in hdr_map:
            findings.append({"severity": "low", "check": f"missing_{h}", "detail": f"Response omits {h} header."})

    acao = hdr_map.get("access-control-allow-origin", [])
    acac = [v.lower() for v in hdr_map.get("access-control-allow-credentials", [])]
    if any(v == "*" for v in acao) and "true" in acac:
        findings.append({
            "severity": "high",
            "check": "permissive_cors_credentials",
            "detail": "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true.",
        })
    elif any(v == "*" for v in acao):
        findings.append({
            "severity": "medium",
            "check": "wildcard_cors",
            "detail": "Access-Control-Allow-Origin is set to wildcard '*'.",
        })

    for cookie in hdr_map.get("set-cookie", []):
        low = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        missing = [flag for flag in ("httponly", "secure", "samesite") if flag not in low]
        if missing:
            findings.append({
                "severity": "medium",
                "check": "weak_cookie_flags",
                "detail": f"Cookie '{name}' missing flags: {', '.join(missing)}.",
            })

    if re.search(r"(?:api[_-]?key|secret|password)\"\s*:\s*\"[^\"*]{6,}\"", resp["body"], re.IGNORECASE):
        findings.append({
            "severity": "high",
            "check": "potential_secret_echo",
            "detail": "Response body appears to contain unmasked secret/api_key/password value.",
        })

    return {
        "request_start_line": req["start_line"] if req else None,
        "response_start_line": resp["start_line"],
        "header_count": len(resp["headers"]),
        "body_bytes": len(resp["body"].encode("utf-8")),
        "finding_count": len(findings),
        "findings": findings,
    }


def parse_burp_xml_text(xml_text: str, *, limit: int = 50) -> dict[str, Any]:
    if "<!ENTITY" in xml_text.upper() or "<!DOCTYPE" in xml_text.upper():
        raise ValueError("XML DOCTYPE/ENTITY declarations are rejected for XXE safety")
    root = ET.fromstring(xml_text)
    items: list[dict[str, Any]] = []
    for elem in root.findall(".//item")[: max(1, min(limit, 200))]:
        req_el = elem.find("request")
        resp_el = elem.find("response")
        req_txt = _decode_maybe_b64(req_el.text if req_el is not None else "", (req_el is not None and req_el.attrib.get("base64") == "true"))
        resp_txt = _decode_maybe_b64(resp_el.text if resp_el is not None else "", (resp_el is not None and resp_el.attrib.get("base64") == "true"))
        items.append({
            "url": (elem.findtext("url") or "").strip(),
            "host": (elem.findtext("host") or "").strip(),
            "method": (elem.findtext("method") or "").strip(),
            "status": (elem.findtext("status") or "").strip(),
            "request_preview": req_txt[:400],
            "response_preview": resp_txt[:400],
            "audit_summary": audit_http_raw(resp_txt, req_txt)["findings"] if resp_txt else [],
        })
    return {"item_count": len(items), "items": items}


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def decode_jwt(token: str) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) < 2:
        raise ValueError("invalid JWT structure (expected header.payload[.signature])")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    warnings: list[str] = []
    alg = str(header.get("alg") or "")
    if alg.lower() == "none" or not alg:
        warnings.append("JWT uses 'none' or missing algorithm (signature bypass risk)")
    if len(parts) < 3 or not parts[2]:
        warnings.append("JWT has empty signature segment")
    exp = payload.get("exp")
    if exp is None:
        warnings.append("JWT payload omits 'exp' expiration claim")
    elif isinstance(exp, (int, float)) and exp < time.time():
        warnings.append("JWT token is expired")
    return {"header": header, "payload": payload, "has_signature": len(parts) >= 3 and bool(parts[2]), "warnings": warnings}


def _bridge_rpc(method: str, params: dict[str, Any] | None = None, bridge_url: str | None = None) -> dict[str, Any]:
    raw = (bridge_url or os.environ.get("BURP_BRIDGE_URL") or DEFAULT_BRIDGE_URL).strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"invalid BURP_BRIDGE_URL: {raw!r}")
    if parsed.hostname.lower() not in LOOPBACK_HOSTS:
        raise ValueError("BURP_BRIDGE_URL must point to loopback (127.0.0.1 / localhost)")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode("utf-8")
    req = urllib.request.Request(raw, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=8.0) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


TOOLS = [
    {
        "name": "parse_burp_xml",
        "description": "Parse a Burp Suite exported XML history payload or file (auto Base64 decoding + security header audit).",
        "inputSchema": {
            "type": "object",
            "properties": {"xml_text": {"type": "string"}, "file_path": {"type": "string"}, "limit": {"type": "integer", "default": 50}},
        },
    },
    {
        "name": "audit_http_message",
        "description": "Audit raw HTTP response (and optional request) for missing security headers, permissive CORS, weak Cookie flags, and unmasked secrets.",
        "inputSchema": {
            "type": "object",
            "required": ["raw_response"],
            "properties": {"raw_response": {"type": "string"}, "raw_request": {"type": "string"}},
        },
    },
    {
        "name": "decode_jwt_token",
        "description": "Decode a JWT token header/payload and flag common risks (alg=none, missing signature, missing/expired exp).",
        "inputSchema": {
            "type": "object",
            "required": ["token"],
            "properties": {"token": {"type": "string"}},
        },
    },
    {
        "name": "transform_codec",
        "description": "Encode or decode strings using url_decode, url_encode, base64_decode, base64_encode, or html_unescape.",
        "inputSchema": {
            "type": "object",
            "required": ["mode", "text"],
            "properties": {"mode": {"type": "string"}, "text": {"type": "string"}},
        },
    },
    {
        "name": "diff_http_responses",
        "description": "Compare two raw HTTP responses (status line, header differences, and unified body diff) to spot authz/IDOR deltas.",
        "inputSchema": {
            "type": "object",
            "required": ["response_a", "response_b"],
            "properties": {"response_a": {"type": "string"}, "response_b": {"type": "string"}},
        },
    },
    {
        "name": "burp_bridge_call",
        "description": "Send a JSON-RPC call to a running local loopback Burp Suite MCP bridge (default http://127.0.0.1:9876).",
        "inputSchema": {
            "type": "object",
            "required": ["method"],
            "properties": {"method": {"type": "string"}, "params": {"type": "object"}, "bridge_url": {"type": "string"}},
        },
    },
]


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "parse_burp_xml":
        if args.get("file_path"):
            p = Path(str(args["file_path"])).resolve()
            raw = p.read_bytes()
            if len(raw) > MAX_INPUT_BYTES:
                raise ValueError("XML file exceeds 10MB limit")
            xml_text = raw.decode("utf-8", errors="replace")
        elif args.get("xml_text"):
            xml_text = str(args["xml_text"])
        else:
            raise ValueError("provide xml_text or file_path")
        return parse_burp_xml_text(xml_text, limit=int(args.get("limit") or 50))

    if name == "audit_http_message":
        return audit_http_raw(str(args["raw_response"]), str(args.get("raw_request") or ""))

    if name == "decode_jwt_token":
        return decode_jwt(str(args["token"]))

    if name == "transform_codec":
        mode = str(args["mode"]).strip().lower()
        text = str(args["text"])
        if mode == "url_decode":
            out = urllib.parse.unquote(text)
        elif mode == "url_encode":
            out = urllib.parse.quote(text, safe="")
        elif mode == "base64_decode":
            out = base64.b64decode(text).decode("utf-8", errors="replace")
        elif mode == "base64_encode":
            out = base64.b64encode(text.encode("utf-8")).decode("ascii")
        elif mode == "html_unescape":
            out = html.unescape(text)
        else:
            raise ValueError(f"unsupported codec mode: {mode!r}")
        return {"mode": mode, "result": out}

    if name == "diff_http_responses":
        a = parse_raw_http(str(args["response_a"]))
        b = parse_raw_http(str(args["response_b"]))
        diff_lines = list(difflib.unified_diff(
            a["body"].splitlines(), b["body"].splitlines(), fromfile="response_a", tofile="response_b", lineterm=""
        ))
        return {
            "status_a": a["start_line"],
            "status_b": b["start_line"],
            "status_changed": a["start_line"] != b["start_line"],
            "body_diff_lines": diff_lines[:200],
        }

    if name == "burp_bridge_call":
        return _bridge_rpc(str(args["method"]), args.get("params"), args.get("bridge_url"))

    raise ValueError(f"unknown tool: {name}")


def handle_jsonrpc(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO},
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            res = handle_tool_call(str(params.get("name") or ""), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}]},
            }
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_jsonrpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def run_self_test() -> int:
    assert handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})["result"]["serverInfo"]["name"] == "burpsuite-http-mcp"
    assert len(handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]) == 6

    raw_req = "GET /api/v1/profile HTTP/1.1\r\nHost: demo.local\r\n\r\n"
    raw_resp = (
        "HTTP/1.1 200 OK\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Credentials: true\r\n"
        "Set-Cookie: sid=abc123; Path=/\r\n\r\n"
        '{"user":"alice","api_key":"sk-live-123456789"}'
    )
    xml_sample = (
        "<items><item>"
        "<url>https://demo.local/api/v1/profile</url><host>demo.local</host><method>GET</method><status>200</status>"
        f'<request base64="true">{base64.b64encode(raw_req.encode()).decode()}</request>'
        f'<response base64="true">{base64.b64encode(raw_resp.encode()).decode()}</response>'
        "</item></items>"
    )
    parsed = handle_tool_call("parse_burp_xml", {"xml_text": xml_sample})
    assert parsed["item_count"] == 1 and len(parsed["items"][0]["audit_summary"]) >= 3, parsed

    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"sub":"alice"}').decode().rstrip("=")
    jwt_res = handle_tool_call("decode_jwt_token", {"token": f"{jwt_hdr}.{jwt_pay}."})
    assert len(jwt_res["warnings"]) >= 2, jwt_res

    diff_res = handle_tool_call("diff_http_responses", {
        "response_a": "HTTP/1.1 200 OK\r\n\r\n{\"role\":\"user\"}",
        "response_b": "HTTP/1.1 200 OK\r\n\r\n{\"role\":\"admin\"}",
    })
    assert any("+{\"role\":\"admin\"}" in l for l in diff_res["body_diff_lines"]), diff_res

    # Loopback mock bridge test via standard HTTPServer (clean across Windows/Linux)
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _MockBurp(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                self.rfile.read(length)
            body = b'{"jsonrpc":"2.0","id":1,"result":{"status":"connected","items":12}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: Any) -> None:
            return

    httpd = HTTPServer(("127.0.0.1", 0), _MockBurp)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.handle_request, daemon=True)
    t.start()
    try:
        br = handle_tool_call("burp_bridge_call", {"method": "get_proxy_history", "bridge_url": f"http://127.0.0.1:{port}"})
        assert br["result"]["status"] == "connected", br
    finally:
        httpd.server_close()

    print("SELF_TEST_PASSED: burpsuite-http-mcp 6 tools + loopback bridge verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="openJiuwen Burp Suite & HTTP audit stdio MCP connector")
    parser.add_argument("--self-test", action="store_true", help="Run zero-dependency self-test")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
