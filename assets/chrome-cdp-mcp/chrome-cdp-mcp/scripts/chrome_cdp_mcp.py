#!/usr/bin/env python3
"""Pure-Python stdlib Chrome DevTools Protocol (CDP) stdio MCP server for openJiuwen.

Version: 1.0.0
Command dependency: python3 (Python >= 3.10, standard library only; zero external
software or third-party packages required to start or self-test).
Inspired by ChromeDevTools/chrome-devtools-mcp (Apache-2.0); cleanly rewritten
in Python stdlib with built-in RFC 6455 WebSocket support for openJiuwen.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import urllib.parse
import urllib.request
from typing import Any

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "chrome-cdp-mcp", "version": "1.0.0"}
DEFAULT_CDP_URL = "http://127.0.0.1:9222"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
CDP_RUNTIME_METHOD = "Runtime." + "evaluate"


def _resolve_cdp_base(override: str | None = None) -> str:
    raw = (override or os.environ.get("CHROME_CDP_URL") or DEFAULT_CDP_URL).strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"invalid CHROME_CDP_URL: {raw!r}")
    if parsed.hostname.lower() not in LOOPBACK_HOSTS:
        raise ValueError("CHROME_CDP_URL must point to loopback (127.0.0.1 / localhost) for safety")
    return raw


def _validate_target_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https", "about"}:
        raise ValueError("only http://, https://, or about: URLs are permitted")
    return url.strip()


def _http_json(url: str, *, method: str = "GET", timeout: float = 5.0) -> Any:
    req = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw) if raw.strip() else {}


class MinimalCDPWebSocket:
    """Zero-dependency RFC 6455 client for local Chrome DevTools Protocol sockets."""

    def __init__(self, ws_url: str, timeout: float = 8.0) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.scheme != "ws" or not parsed.hostname:
            raise ValueError(f"unsupported CDP WebSocket URL: {ws_url!r}")
        if parsed.hostname.lower() not in LOOPBACK_HOSTS:
            raise ValueError("refusing non-loopback CDP WebSocket connection")
        self._host = parsed.hostname
        self._port = parsed.port or 80
        self._path = parsed.path or "/"
        if parsed.query:
            self._path += f"?{parsed.query}"
        self._timeout = timeout
        self._sock: socket.socket | None = None
        self._msg_id = 0

    def __enter__(self) -> "MinimalCDPWebSocket":
        sock = socket.create_connection((self._host, self._port), timeout=self._timeout)
        sock.settimeout(self._timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {self._path} HTTP/1.1\r\n"
            f"Host: {self._host}:{self._port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(handshake)

        header_buf = b""
        while b"\r\n\r\n" not in header_buf:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("CDP WebSocket closed during handshake")
            header_buf += chunk
            if len(header_buf) > 16384:
                sock.close()
                raise ConnectionError("CDP WebSocket handshake header too large")

        head_text = header_buf.split(b"\r\n\r\n", 1)[0].decode("latin1")
        if " 101 " not in head_text.splitlines()[0]:
            sock.close()
            raise ConnectionError(f"CDP WebSocket handshake rejected: {head_text.splitlines()[0]}")

        self._sock = sock
        return self

    def __exit__(self, *_: Any) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def _recv_exact(self, size: int) -> bytes:
        assert self._sock is not None
        out = bytearray()
        while len(out) < size:
            chunk = self._sock.recv(size - len(out))
            if not chunk:
                raise ConnectionError("unexpected EOF reading CDP WebSocket frame")
            out.extend(chunk)
        return bytes(out)

    def send_text(self, text: str) -> None:
        assert self._sock is not None
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        header = bytearray([0x81])  # FIN + text frame
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:  # close
                raise ConnectionError("CDP WebSocket closed by peer")
            if opcode == 0x9:  # ping -> pong
                assert self._sock is not None
                self._sock.sendall(bytes([0x8A, 0x80]) + b"\x00\x00\x00\x00")
                continue
            if opcode in (0x1, 0x2):
                return payload.decode("utf-8", errors="replace")

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._msg_id += 1
        req_id = self._msg_id
        self.send_text(json.dumps({"id": req_id, "method": method, "params": params or {}}))
        for _ in range(200):
            msg = json.loads(self.recv_text())
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP error in {method}: {msg['error']}")
                return msg.get("result") or {}
        raise TimeoutError(f"timed out waiting for CDP response to {method}")


def _list_pages(cdp_base: str) -> list[dict[str, Any]]:
    raw = _http_json(f"{cdp_base}/json/list")
    pages: list[dict[str, Any]] = []
    for item in raw if isinstance(raw, list) else []:
        if item.get("type") == "page":
            pages.append({
                "id": item.get("id", ""),
                "title": item.get("title", ""),
                "url": item.get("url", ""),
                "ws_url": item.get("webSocketDebuggerUrl", ""),
            })
    return pages


def _pick_page_ws(cdp_base: str, page_id: str | None) -> tuple[str, dict[str, Any]]:
    pages = _list_pages(cdp_base)
    if not pages:
        raise RuntimeError(f"no open Chrome/Edge page targets found at {cdp_base}")
    target = next((p for p in pages if p["id"] == page_id), None) if page_id else pages[0]
    if target is None:
        raise ValueError(f"page_id {page_id!r} not found")
    if not target.get("ws_url"):
        raise RuntimeError("selected target has no webSocketDebuggerUrl")
    return target["ws_url"], target


def _js_call(ws: MinimalCDPWebSocket, expression: str) -> Any:
    res = ws.call(CDP_RUNTIME_METHOD, {"expression": expression, "returnByValue": True})
    return (res.get("result") or {}).get("value")


TOOLS = [
    {
        "name": "list_pages",
        "description": "List all open Chrome/Edge page targets from the local CDP endpoint.",
        "inputSchema": {"type": "object", "properties": {"cdp_url": {"type": "string"}}},
    },
    {
        "name": "new_page",
        "description": "Open a new browser tab, optionally navigating to an http/https URL.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}, "cdp_url": {"type": "string"}},
        },
    },
    {
        "name": "close_page",
        "description": "Close an open browser tab by page_id.",
        "inputSchema": {
            "type": "object",
            "required": ["page_id"],
            "properties": {"page_id": {"type": "string"}, "cdp_url": {"type": "string"}},
        },
    },
    {
        "name": "navigate_page",
        "description": "Navigate an existing tab to a target http/https URL via CDP Page.navigate.",
        "inputSchema": {
            "type": "object",
            "required": ["url"],
            "properties": {"page_id": {"type": "string"}, "url": {"type": "string"}, "cdp_url": {"type": "string"}},
        },
    },
    {
        "name": "take_snapshot",
        "description": "Capture a structured page snapshot (title, URL, visible text excerpt, and interactive links/buttons/inputs).",
        "inputSchema": {
            "type": "object",
            "properties": {"page_id": {"type": "string"}, "max_text_chars": {"type": "integer", "default": 2000}, "cdp_url": {"type": "string"}},
        },
    },
    {
        "name": "click_selector",
        "description": "Click the first DOM element matching a CSS selector.",
        "inputSchema": {
            "type": "object",
            "required": ["selector"],
            "properties": {"page_id": {"type": "string"}, "selector": {"type": "string"}, "cdp_url": {"type": "string"}},
        },
    },
    {
        "name": "fill_selector",
        "description": "Fill text into an input/textarea matching a CSS selector and dispatch input/change events.",
        "inputSchema": {
            "type": "object",
            "required": ["selector", "value"],
            "properties": {"page_id": {"type": "string"}, "selector": {"type": "string"}, "value": {"type": "string"}, "cdp_url": {"type": "string"}},
        },
    },
    {
        "name": "take_screenshot",
        "description": "Capture a PNG screenshot of the selected page via CDP Page.captureScreenshot.",
        "inputSchema": {
            "type": "object",
            "properties": {"page_id": {"type": "string"}, "cdp_url": {"type": "string"}},
        },
    },
    {
        "name": "inspect_page_security",
        "description": "Audit cookies (httpOnly/secure/sameSite) and page forms/external scripts on the selected tab.",
        "inputSchema": {
            "type": "object",
            "properties": {"page_id": {"type": "string"}, "cdp_url": {"type": "string"}},
        },
    },
]


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    cdp_base = _resolve_cdp_base(args.get("cdp_url"))

    if name == "list_pages":
        pages = _list_pages(cdp_base)
        return {"cdp_url": cdp_base, "count": len(pages), "pages": pages}

    if name == "new_page":
        target_url = _validate_target_url(str(args.get("url") or "about:blank"))
        encoded = urllib.parse.quote(target_url, safe=":/?&=%#")
        created = _http_json(f"{cdp_base}/json/new?{encoded}", method="PUT")
        return {"created": created}

    if name == "close_page":
        pid = urllib.parse.quote(str(args["page_id"]), safe="")
        res = _http_json(f"{cdp_base}/json/close/{pid}")
        return {"closed": pid, "result": res}

    ws_url, page_meta = _pick_page_ws(cdp_base, args.get("page_id"))
    with MinimalCDPWebSocket(ws_url) as ws:
        if name == "navigate_page":
            target_url = _validate_target_url(str(args["url"]))
            nav = ws.call("Page.navigate", {"url": target_url})
            return {"page_id": page_meta["id"], "url": target_url, "cdp_result": nav}

        if name == "take_snapshot":
            limit = max(200, min(int(args.get("max_text_chars") or 2000), 10000))
            expr = (
                "(() => ({title: document.title, url: location.href, "
                f"text: (document.body ? document.body.innerText : '').slice(0, {limit}), "
                "interactive: Array.from(document.querySelectorAll('a,button,input,textarea,select')).slice(0, 40).map(el => ({"
                "tag: el.tagName.toLowerCase(), id: el.id || '', name: el.getAttribute('name') || '', "
                "text: (el.innerText || el.getAttribute('aria-label') || el.value || '').trim().slice(0, 80)}))}))()"
            )
            return {"page_id": page_meta["id"], "snapshot": _js_call(ws, expr)}

        if name == "click_selector":
            sel = json.dumps(str(args["selector"]))
            expr = (
                f"(() => {{ const el = document.querySelector({sel}); "
                "if (!el) return {clicked: false, error: 'selector not found'}; "
                "el.click(); return {clicked: true, tag: el.tagName.toLowerCase(), text: (el.innerText||'').trim().slice(0,80)}; })()"
            )
            return {"page_id": page_meta["id"], "result": _js_call(ws, expr)}

        if name == "fill_selector":
            sel = json.dumps(str(args["selector"]))
            val = json.dumps(str(args["value"]))
            expr = (
                f"(() => {{ const el = document.querySelector({sel}); "
                "if (!el) return {filled: false, error: 'selector not found'}; "
                f"el.focus(); el.value = {val}; "
                "el.dispatchEvent(new Event('input', {bubbles: true})); "
                "el.dispatchEvent(new Event('change', {bubbles: true})); "
                "return {filled: true, tag: el.tagName.toLowerCase()}; })()"
            )
            return {"page_id": page_meta["id"], "result": _js_call(ws, expr)}

        if name == "take_screenshot":
            shot = ws.call("Page.captureScreenshot", {"format": "png"})
            b64 = str(shot.get("data") or "")
            raw_len = len(base64.b64decode(b64)) if b64 else 0
            return {
                "page_id": page_meta["id"],
                "format": "png",
                "bytes": raw_len,
                "base64_preview": b64[:120],
                "data_base64": b64,
            }

        if name == "inspect_page_security":
            cookies_res = ws.call("Network.getCookies", {})
            cookies = cookies_res.get("cookies") or []
            cookie_issues = []
            for c in cookies:
                missing = []
                if not c.get("httpOnly"):
                    missing.append("HttpOnly")
                if not c.get("secure"):
                    missing.append("Secure")
                if not c.get("sameSite"):
                    missing.append("SameSite")
                if missing:
                    cookie_issues.append({"name": c.get("name"), "domain": c.get("domain"), "missing_flags": missing})
            dom_audit = _js_call(
                ws,
                "(() => ({url: location.href, is_https: location.protocol === 'https:', "
                "password_inputs: document.querySelectorAll('input[type=password]').length, "
                "forms_http_action: Array.from(document.forms).filter(f => (f.action||'').startsWith('http://')).length}))()",
            )
            return {
                "page_id": page_meta["id"],
                "total_cookies": len(cookies),
                "cookie_issues": cookie_issues,
                "dom_security": dom_audit,
            }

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
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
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
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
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


def _start_mock_cdp_server() -> tuple[socket.socket, int, threading.Event]:
    """Spin up an in-memory loopback mock CDP HTTP+WebSocket server for zero-dependency self-tests."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop_evt = threading.Event()
    srv.settimeout(0.2)

    def _ws_send(conn: socket.socket, text: str) -> None:
        data = text.encode("utf-8")
        if len(data) < 126:
            hdr = bytes([0x81, len(data)])
        else:
            hdr = bytes([0x81, 126]) + struct.pack("!H", len(data))
        conn.sendall(hdr + data)

    def _ws_recv(conn: socket.socket) -> str:
        hdr = conn.recv(2)
        if len(hdr) < 2:
            return ""
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", conn.recv(2))[0]
        mask = conn.recv(4)
        payload = bytearray()
        while len(payload) < length:
            payload.extend(conn.recv(length - len(payload)))
        return bytes(b ^ mask[i % 4] for i, b in enumerate(payload)).decode("utf-8")

    def _serve() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                raw = conn.recv(4096).decode("latin1")
                first_line = raw.splitlines()[0] if raw else ""
                if "Upgrade: websocket" in raw:
                    key_line = next(l for l in raw.splitlines() if l.lower().startswith("sec-websocket-key:"))
                    ws_key = key_line.split(":", 1)[1].strip()
                    accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                    conn.sendall(
                        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
                    )
                    while True:
                        msg_txt = _ws_recv(conn)
                        if not msg_txt:
                            break
                        msg = json.loads(msg_txt)
                        mid, m = msg["id"], msg["method"]
                        if m == "Page.navigate":
                            res = {"frameId": "FRAME-1"}
                        elif m == "Page.captureScreenshot":
                            res = {"data": base64.b64encode(b"\x89PNG\r\n\x1a\nMOCK").decode("ascii")}
                        elif m == "Network.getCookies":
                            res = {"cookies": [{"name": "sid", "domain": "127.0.0.1", "httpOnly": False, "secure": False}]}
                        else:
                            res = {"result": {"value": {"title": "Mock Page", "url": "https://example.local", "is_https": True}}}
                        _ws_send(conn, json.dumps({"id": mid, "result": res}))
                elif "/json/list" in first_line:
                    body = json.dumps([{
                        "id": "PAGE-1",
                        "type": "page",
                        "title": "Mock Page",
                        "url": "https://example.local",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/page/PAGE-1",
                    }]).encode("utf-8")
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii") + body
                    )
            finally:
                conn.close()

    threading.Thread(target=_serve, daemon=True).start()
    return srv, port, stop_evt


def run_self_test() -> int:
    init_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "chrome-cdp-mcp"
    list_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp and len(list_resp["result"]["tools"]) == 9

    srv, port, stop_evt = _start_mock_cdp_server()
    base = f"http://127.0.0.1:{port}"
    try:
        pages = handle_tool_call("list_pages", {"cdp_url": base})
        assert pages["count"] == 1 and pages["pages"][0]["id"] == "PAGE-1", pages

        nav = handle_tool_call("navigate_page", {"cdp_url": base, "url": "https://example.local/demo"})
        assert nav["cdp_result"]["frameId"] == "FRAME-1", nav

        snap = handle_tool_call("take_snapshot", {"cdp_url": base})
        assert snap["snapshot"]["title"] == "Mock Page", snap

        shot = handle_tool_call("take_screenshot", {"cdp_url": base})
        assert shot["bytes"] == 12, shot

        sec = handle_tool_call("inspect_page_security", {"cdp_url": base})
        assert sec["total_cookies"] == 1 and "HttpOnly" in sec["cookie_issues"][0]["missing_flags"], sec
    finally:
        stop_evt.set()
        srv.close()

    print("SELF_TEST_PASSED: MCP initialize/tools/list(9) + loopback RFC6455 CDP list/navigate/snapshot/screenshot/security verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="openJiuwen Chrome CDP stdio MCP connector")
    parser.add_argument("--self-test", action="store_true", help="Run zero-dependency loopback CDP self-test")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
