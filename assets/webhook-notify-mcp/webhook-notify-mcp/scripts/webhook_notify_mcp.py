#!/usr/bin/env python3
"""webhook-notify-mcp — Zero-dependency MCP stdio server for Feishu / WeCom / DingTalk webhook alerts.

- 100% Python 3.10+ standard library (urllib, hmac, hashlib, base64, json, time).
- Strict webhook host allowlist (prevents SSRF): open.feishu.cn, open.larksuite.com,
  qyapi.weixin.qq.com, oapi.dingtalk.com.
- Supports HMAC-SHA256 signing for Feishu and DingTalk, plus dry_run preview mode.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SERVER_NAME = "webhook-notify-mcp"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

_ALLOWED_HOSTS: dict[str, set[str]] = {
    "feishu": {"open.feishu.cn", "open.larksuite.com"},
    "wecom": {"qyapi.weixin.qq.com"},
    "dingtalk": {"oapi.dingtalk.com"},
}
_USER_AGENT = "webhook-notify-mcp/1.0.0 (openJiuwen Agentic Hub)"


def _validate_webhook_url(platform: str, url: str, allow_loopback: bool = False) -> tuple[str | None, str | None]:
    raw = (url or "").strip()
    if not raw:
        return None, f"未提供 {platform} Webhook URL（请通过入参或环境变量配置）"
    p = urllib.parse.urlparse(raw)
    host = (p.hostname or "").lower()
    if allow_loopback and host in {"127.0.0.1", "localhost"} and p.scheme in {"http", "https"}:
        return raw, None
    if p.scheme != "https":
        return None, f"安全拦截：{platform} Webhook 必须使用 https://"
    if host not in _ALLOWED_HOSTS.get(platform, set()):
        return None, f"安全拦截：{platform} Webhook 主机 `{host}` 不在官方白名单内"
    return raw, None


def _feishu_sign(timestamp: int, secret: str) -> str:
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def _dingtalk_sign(timestamp_ms: int, secret: str) -> str:
    string_to_sign = f"{timestamp_ms}\n{secret}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), string_to_sign, digestmod=hashlib.sha256).digest()
    return urllib.parse.quote_plus(base64.b64encode(digest).decode("ascii"))


def build_payload(
    platform: str,
    title: str,
    markdown: str,
    severity: str = "info",
    secret: str = "",
) -> dict[str, Any]:
    plat = platform.strip().lower()
    sev = severity.strip().lower()
    header_color = {"critical": "red", "high": "orange", "medium": "yellow", "low": "blue"}.get(sev, "blue")

    if plat == "feishu":
        payload: dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "header": {
                    "title": {"tag": "plain_text", "content": title or "Notification"},
                    "template": header_color,
                },
                "elements": [{"tag": "markdown", "content": markdown}],
            },
        }
        if secret:
            ts = int(time.time())
            payload["timestamp"] = str(ts)
            payload["sign"] = _feishu_sign(ts, secret)
        return payload

    if plat == "wecom":
        body = f"### {title}\n{markdown}" if title else markdown
        return {"msgtype": "markdown", "markdown": {"content": body[:4096]}}

    if plat == "dingtalk":
        return {
            "msgtype": "markdown",
            "markdown": {"title": title or "Notification", "text": f"### {title}\n\n{markdown}" if title else markdown},
        }

    raise ValueError(f"不支持的平台：{platform}")


def _post_json(url: str, payload: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": _USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(65536).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {"raw": raw[:500]}
            return {"success": True, "http_status": resp.status, "response": parsed}
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else ""
        return {"success": False, "http_status": exc.code, "error": f"HTTP {exc.code}: {body[:300]}"}
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "error": f"Webhook 发送失败：{exc}"}


def _send_webhook(
    platform: str,
    title: str,
    markdown: str,
    severity: str = "info",
    webhook_url: str = "",
    secret: str = "",
    dry_run: bool = False,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    if not (markdown or "").strip():
        return {"success": False, "error": "markdown 内容不能为空"}

    env_url_map = {
        "feishu": "FEISHU_WEBHOOK_URL",
        "wecom": "WECOM_WEBHOOK_URL",
        "dingtalk": "DINGTALK_WEBHOOK_URL",
    }
    env_sec_map = {
        "feishu": "FEISHU_WEBHOOK_SECRET",
        "dingtalk": "DINGTALK_WEBHOOK_SECRET",
    }
    effective_url = (webhook_url or os.environ.get(env_url_map[platform], "")).strip()
    effective_secret = (secret or os.environ.get(env_sec_map.get(platform, ""), "")).strip()

    payload = build_payload(platform, title, markdown, severity=severity, secret=effective_secret)
    if dry_run:
        return {
            "success": True,
            "dry_run": True,
            "platform": platform,
            "signed": bool(effective_secret),
            "payload": payload,
        }

    valid_url, err = _validate_webhook_url(platform, effective_url, allow_loopback=allow_loopback)
    if err or valid_url is None:
        return {"success": False, "error": err or "Webhook URL 校验失败"}

    if platform == "dingtalk" and effective_secret:
        ts_ms = int(time.time() * 1000)
        sig = _dingtalk_sign(ts_ms, effective_secret)
        sep = "&" if "?" in valid_url else "?"
        valid_url = f"{valid_url}{sep}timestamp={ts_ms}&sign={sig}"

    res = _post_json(valid_url, payload)
    res["platform"] = platform
    res["signed"] = bool(effective_secret)
    return res


TOOLS: list[dict[str, Any]] = [
    {
        "name": "webhook_preview_payload",
        "description": "Offline preview of formatted Feishu card, WeCom markdown, or DingTalk markdown webhook payload (no network call).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "platform": {"type": "string", "enum": ["feishu", "wecom", "dingtalk"]},
                "title": {"type": "string", "description": "Alert/card title"},
                "markdown": {"type": "string", "description": "Markdown body"},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
            },
            "required": ["platform", "markdown"],
        },
    },
    {
        "name": "webhook_send_feishu",
        "description": "Send an interactive Markdown card to a Feishu/Lark custom robot webhook (uses FEISHU_WEBHOOK_URL & optional FEISHU_WEBHOOK_SECRET).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "markdown": {"type": "string"},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "webhook_url": {"type": "string", "description": "Optional override (must be open.feishu.cn or open.larksuite.com)"},
                "dry_run": {"type": "boolean", "description": "Preview without sending (default false)"},
            },
            "required": ["markdown"],
        },
    },
    {
        "name": "webhook_send_wecom",
        "description": "Send a Markdown message to a WeCom (企业微信) robot webhook (uses WECOM_WEBHOOK_URL).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "markdown": {"type": "string"},
                "webhook_url": {"type": "string", "description": "Optional override (must be qyapi.weixin.qq.com)"},
                "dry_run": {"type": "boolean"},
            },
            "required": ["markdown"],
        },
    },
    {
        "name": "webhook_send_dingtalk",
        "description": "Send a Markdown message to a DingTalk (钉钉) robot webhook with optional HMAC-SHA256 signing (uses DINGTALK_WEBHOOK_URL & DINGTALK_WEBHOOK_SECRET).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "markdown": {"type": "string"},
                "webhook_url": {"type": "string", "description": "Optional override (must be oapi.dingtalk.com)"},
                "dry_run": {"type": "boolean"},
            },
            "required": ["markdown"],
        },
    },
]


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    args = arguments if isinstance(arguments, dict) else {}
    if name == "webhook_preview_payload":
        plat = str(args.get("platform") or "").strip().lower()
        if plat not in _ALLOWED_HOSTS:
            return {"success": False, "error": f"不支持的平台：{plat!r}"}
        return _send_webhook(
            plat,
            str(args.get("title") or ""),
            str(args.get("markdown") or ""),
            severity=str(args.get("severity") or "info"),
            dry_run=True,
        )
    if name == "webhook_send_feishu":
        return _send_webhook(
            "feishu",
            str(args.get("title") or "Alert"),
            str(args.get("markdown") or ""),
            severity=str(args.get("severity") or "info"),
            webhook_url=str(args.get("webhook_url") or ""),
            dry_run=bool(args.get("dry_run", False)),
        )
    if name == "webhook_send_wecom":
        return _send_webhook(
            "wecom",
            str(args.get("title") or ""),
            str(args.get("markdown") or ""),
            webhook_url=str(args.get("webhook_url") or ""),
            dry_run=bool(args.get("dry_run", False)),
        )
    if name == "webhook_send_dingtalk":
        return _send_webhook(
            "dingtalk",
            str(args.get("title") or "Alert"),
            str(args.get("markdown") or ""),
            webhook_url=str(args.get("webhook_url") or ""),
            dry_run=bool(args.get("dry_run", False)),
        )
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

    # SSRF host allowlist check
    bad = call_tool("webhook_send_feishu", {"title": "t", "markdown": "hi", "webhook_url": "https://evil.example.com/hook"})
    assert bad["success"] is False and "白名单" in bad["error"]

    # Offline preview
    prev = call_tool("webhook_preview_payload", {"platform": "feishu", "title": "Vuln Alert", "markdown": "**High** CWE-89", "severity": "high"})
    assert prev["success"] and prev["payload"]["card"]["header"]["template"] == "orange"

    # Loopback POST + HMAC signing check
    received: list[dict[str, Any]] = []

    class _H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append({"path": self.path, "body": body})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"code":0,"msg":"ok"}')

        def log_message(self, fmt, *args):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        r_fs = _send_webhook(
            "feishu", "CI Green", "All tests passed", secret="test-sec",
            webhook_url=f"http://127.0.0.1:{port}/feishu", allow_loopback=True,
        )
        assert r_fs["success"] and r_fs["signed"] is True and "sign" in received[-1]["body"]

        r_dt = _send_webhook(
            "dingtalk", "CI Green", "All tests passed", secret="SEC123",
            webhook_url=f"http://127.0.0.1:{port}/dingtalk?access_token=abc", allow_loopback=True,
        )
        assert r_dt["success"] and "sign=" in received[-1]["path"]
    finally:
        srv.shutdown()
        srv.server_close()

    print("SELF_TEST_PASSED: webhook-notify-mcp 4 tools + allowlist + HMAC signing + loopback POST verified.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Feishu/WeCom/DingTalk webhook MCP stdio server")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        return _run_self_test()
    _serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
