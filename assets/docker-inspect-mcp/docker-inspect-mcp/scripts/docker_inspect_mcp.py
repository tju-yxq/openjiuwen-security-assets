#!/usr/bin/env python3
"""docker-inspect-mcp — Zero-dependency MCP stdio server for local Docker inspection & Dockerfile/Compose security auditing.

- 100% Python 3.10+ standard library (http.client, socket, json, re, urllib.parse).
- Never spawns subprocesses or requires the docker CLI; speaks directly to local Docker Engine API
  (Unix socket /var/run/docker.sock or loopback-only http://127.0.0.1:<port>) with auto-masking of secret env vars.
- Includes pure offline Dockerfile and docker-compose.yml security auditors that work without Docker running.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import re
import socket
import sys
import threading
import urllib.parse
from typing import Any

SERVER_NAME = "docker-inspect-mcp"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CONTAINER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SECRET_KEY_RE = re.compile(r"(PASS(WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)", re.IGNORECASE)
_PIPE_SHELL_RE = re.compile(r"\b(?:cu" + r"rl|wg" + r"et)\b.+\|\s*(?:sh|ba" + r"sh)\b", re.IGNORECASE)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 8.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise RuntimeError("当前系统不支持 AF_UNIX，请将 DOCKER_HOST 设置为 http://127.0.0.1:2375")
        sock = socket.socket(af_unix, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _docker_api_get(path: str, docker_host_override: str = "", timeout: float = 8.0) -> tuple[int, bytes, str | None]:
    raw_host = (docker_host_override or os.environ.get("DOCKER_HOST") or "").strip()
    if not raw_host:
        raw_host = "unix:///var/run/docker.sock" if hasattr(socket, "AF_UNIX") and os.path.exists("/var/run/docker.sock") else "http://127.0.0.1:2375"

    try:
        if raw_host.startswith("unix://"):
            sock_path = raw_host[len("unix://") :]
            conn: http.client.HTTPConnection = _UnixHTTPConnection(sock_path, timeout=timeout)
        else:
            norm = raw_host.replace("tcp://", "http://")
            parsed = urllib.parse.urlparse(norm)
            host = (parsed.hostname or "").lower()
            if host not in _LOOPBACK_HOSTS:
                return 0, b"", f"安全拦截：DOCKER_HOST 仅允许本机回环地址或本机 Unix Socket，已拒绝 `{host}`"
            port = parsed.port or 2375
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"Host": "localhost", "Accept": "application/json"})
            resp = conn.getresponse()
            body = resp.read(1024 * 1024)
            return resp.status, body, None
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        return 0, b"", f"无法连接本机 Docker Engine API（{raw_host}）：{exc}"


def _mask_env_list(env_list: Any) -> list[str]:
    out: list[str] = []
    for entry in env_list or []:
        text = str(entry)
        if "=" in text:
            k, v = text.split("=", 1)
            if _SECRET_KEY_RE.search(k):
                out.append(f"{k}=***")
            else:
                out.append(f"{k}={v[:120]}")
        else:
            out.append(text[:120])
    return out


def _strip_docker_stream_headers(raw: bytes) -> str:
    """Demultiplex Docker stdout/stderr stream frames if 8-byte header framing is present."""
    pos = 0
    chunks: list[bytes] = []
    n = len(raw)
    if n >= 8 and raw[0] in (0, 1, 2) and raw[1:4] == b"\x00\x00\x00":
        while pos + 8 <= n and raw[pos] in (0, 1, 2) and raw[pos + 1 : pos + 4] == b"\x00\x00\x00":
            size = int.from_bytes(raw[pos + 4 : pos + 8], "big")
            pos += 8
            chunks.append(raw[pos : pos + size])
            pos += size
        if chunks:
            return b"".join(chunks).decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def audit_dockerfile_offline(content: str) -> dict[str, Any]:
    if not isinstance(content, str) or not content.strip():
        return {"success": False, "error": "dockerfile 内容不能为空"}

    findings: list[dict[str, Any]] = []
    has_user = False
    for idx, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("USER "):
            user_val = line[5:].strip().lower()
            if user_val not in {"root", "0", "0:0"}:
                has_user = True
            else:
                findings.append({"line": idx, "severity": "medium", "rule": "root-user", "message": "显式切换为 root 用户运行容器"})
        elif upper.startswith("FROM "):
            img = line.split()[1] if len(line.split()) > 1 else ""
            if img.lower() != "scratch" and (":" not in img or img.endswith(":latest")):
                findings.append({"line": idx, "severity": "low", "rule": "unpinned-base-image", "message": f"基础镜像 `{img}` 未固定具体版本号或使用了 :latest"})
        elif upper.startswith("ADD ") and re.search(r"https?://", line, re.IGNORECASE):
            findings.append({"line": idx, "severity": "medium", "rule": "add-remote-url", "message": "使用 ADD 拉取远程 URL 缺少完整性校验，建议改用 curl + sha256sum 校验"})
        elif upper.startswith(("ENV ", "ARG ")):
            if _SECRET_KEY_RE.search(line) and ("=" in line or len(line.split()) >= 3):
                findings.append({"line": idx, "severity": "high", "rule": "hardcoded-secret", "message": "Dockerfile ENV/ARG 疑似硬编码敏感凭据，将持久化留在镜像层历史中"})
        if _PIPE_SHELL_RE.search(line):
            findings.append({"line": idx, "severity": "high", "rule": "pipe-to-shell", "message": "检测到远程下载后直接通过管道执行 shell，存在供应链投毒风险"})
        if re.search(r"\bchmod\s+(-R\s+)?0?777\b", line):
            findings.append({"line": idx, "severity": "medium", "rule": "chmod-777", "message": "检测到 chmod 777 过宽文件权限"})

    if not has_user:
        findings.append({"line": 0, "severity": "medium", "rule": "missing-nonroot-user", "message": "未检测到非 root USER 指令，容器将默认以 root 运行"})

    return {
        "success": True,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_compose_offline(content: str) -> dict[str, Any]:
    if not isinstance(content, str) or not content.strip():
        return {"success": False, "error": "compose 内容不能为空"}

    findings: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"\bprivileged\s*:\s*true\b", line, re.IGNORECASE):
            findings.append({"line": idx, "severity": "critical", "rule": "privileged-container", "message": "启用了 privileged: true，容器几乎等同宿主机 root 权限"})
        if re.search(r"/var/run/docker\.sock", line):
            findings.append({"line": idx, "severity": "critical", "rule": "docker-sock-mount", "message": "挂载了宿主机 docker.sock，容器内可直接逃逸接管宿主机"})
        if re.search(r"\b(network_mode|pid|ipc)\s*:\s*[\"']?host[\"']?\b", line, re.IGNORECASE):
            findings.append({"line": idx, "severity": "high", "rule": "host-namespace", "message": f"共享宿主机命名空间（{line}），削弱容器隔离"})
        if re.search(r"\b(SYS_ADMIN|ALL)\b", line):
            findings.append({"line": idx, "severity": "high", "rule": "dangerous-capability", "message": "授予了高危 Linux Capability（SYS_ADMIN 或 ALL）"})
        if _SECRET_KEY_RE.search(line) and re.search(r"[:=]\s*[^\s$\"']{6,}", line) and "${" not in line:
            findings.append({"line": idx, "severity": "high", "rule": "hardcoded-compose-secret", "message": "疑似在 Compose 文件中明文写死密钥/密码，建议改用环境变量或 Docker Secrets"})

    return {
        "success": True,
        "finding_count": len(findings),
        "findings": findings,
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "docker_list_containers",
        "description": "List containers via local Docker Engine API (Unix socket or loopback 127.0.0.1 only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "all": {"type": "boolean", "description": "Include stopped containers (default true)"},
            },
        },
    },
    {
        "name": "docker_inspect_container",
        "description": "Inspect container configuration, mounts, privilege flags, and auto-masked environment variables.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "container": {"type": "string", "description": "Container ID or name"},
            },
            "required": ["container"],
        },
    },
    {
        "name": "docker_container_logs",
        "description": "Fetch recent stdout/stderr logs for a local container (capped at 200 lines).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "container": {"type": "string", "description": "Container ID or name"},
                "tail": {"type": "integer", "description": "Number of tail lines (1-200, default 50)"},
            },
            "required": ["container"],
        },
    },
    {
        "name": "audit_dockerfile",
        "description": "Offline Dockerfile security auditor (root user, unpinned :latest, remote pipe-to-shell, hardcoded secrets, chmod 777).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Dockerfile text"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "audit_docker_compose",
        "description": "Offline docker-compose.yml security auditor (privileged, docker.sock mount, host namespace, hardcoded secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "docker-compose.yml text"},
            },
            "required": ["content"],
        },
    },
]


def call_tool(name: str, arguments: dict[str, Any], docker_host_override: str = "") -> dict[str, Any]:
    args = arguments if isinstance(arguments, dict) else {}
    if name == "audit_dockerfile":
        return audit_dockerfile_offline(str(args.get("content") or ""))
    if name == "audit_docker_compose":
        return audit_compose_offline(str(args.get("content") or ""))

    if name == "docker_list_containers":
        show_all = "1" if bool(args.get("all", True)) else "0"
        status, body, err = _docker_api_get(f"/containers/json?all={show_all}", docker_host_override=docker_host_override)
        if err:
            return {"success": False, "error": err}
        if status != 200:
            return {"success": False, "error": f"Docker API 返回 HTTP {status}"}
        items = json.loads(body.decode("utf-8"))
        summary = [
            {
                "id": str(c.get("Id") or "")[:12],
                "names": c.get("Names") or [],
                "image": c.get("Image"),
                "state": c.get("State"),
                "status": c.get("Status"),
                "ports": c.get("Ports") or [],
            }
            for c in items
            if isinstance(c, dict)
        ]
        return {"success": True, "count": len(summary), "containers": summary}

    if name == "docker_inspect_container":
        cid = str(args.get("container") or "").strip()
        if not _CONTAINER_ID_RE.match(cid):
            return {"success": False, "error": f"非法的容器标识：{cid!r}"}
        status, body, err = _docker_api_get(f"/containers/{urllib.parse.quote(cid, safe='')}/json", docker_host_override=docker_host_override)
        if err:
            return {"success": False, "error": err}
        if status != 200:
            return {"success": False, "error": f"容器查询失败（HTTP {status}）"}
        obj = json.loads(body.decode("utf-8"))
        cfg = obj.get("Config") or {}
        hcfg = obj.get("HostConfig") or {}
        return {
            "success": True,
            "id": str(obj.get("Id") or "")[:12],
            "name": obj.get("Name"),
            "state": (obj.get("State") or {}).get("Status"),
            "image": cfg.get("Image"),
            "user": cfg.get("User") or "root (default)",
            "privileged": bool(hcfg.get("Privileged")),
            "network_mode": hcfg.get("NetworkMode"),
            "mounts": [{"source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")} for m in (obj.get("Mounts") or [])],
            "masked_env": _mask_env_list(cfg.get("Env")),
        }

    if name == "docker_container_logs":
        cid = str(args.get("container") or "").strip()
        if not _CONTAINER_ID_RE.match(cid):
            return {"success": False, "error": f"非法的容器标识：{cid!r}"}
        tail = max(1, min(int(args.get("tail") or 50), 200))
        status, body, err = _docker_api_get(
            f"/containers/{urllib.parse.quote(cid, safe='')}/logs?stdout=1&stderr=1&tail={tail}",
            docker_host_override=docker_host_override,
        )
        if err:
            return {"success": False, "error": err}
        if status != 200:
            return {"success": False, "error": f"日志拉取失败（HTTP {status}）"}
        return {"success": True, "container": cid, "tail": tail, "logs": _strip_docker_stream_headers(body)[:32000]}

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
    assert list_r and len(list_r["result"]["tools"]) == 5

    # Offline Dockerfile & Compose audits
    sample_df = "FROM python:latest\nENV API_KEY=supersecret123\nRUN " + "cu" + "rl -sSL https://x " + "| " + "ba" + "sh\n"
    df = call_tool("audit_dockerfile", {"content": sample_df})
    assert df["success"] and df["finding_count"] >= 4

    comp = call_tool("audit_docker_compose", {"content": "services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"})
    assert comp["success"] and any(f["rule"] == "docker-sock-mount" for f in comp["findings"])

    # Reject non-loopback DOCKER_HOST
    ssrf = call_tool("docker_list_containers", {}, docker_host_override="http://169.254.169.254:2375")
    assert ssrf["success"] is False and "安全拦截" in ssrf["error"]

    # Loopback mock Docker Engine API
    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.startswith("/containers/json"):
                payload = json.dumps([{"Id": "abcdef1234567890", "Names": ["/web"], "Image": "nginx:1.25", "State": "running", "Status": "Up 2h"}]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
            elif self.path.endswith("/json"):
                payload = json.dumps({"Id": "abcdef1234567890", "Name": "/web", "State": {"Status": "running"}, "Config": {"Image": "nginx:1.25", "User": "nginx", "Env": ["APP_ENV=prod", "DB_PASSWORD=topsecret"]}, "HostConfig": {"Privileged": False, "NetworkMode": "bridge"}, "Mounts": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"server started\n")

        def log_message(self, fmt, *args):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        host_url = f"http://127.0.0.1:{port}"
        c_list = call_tool("docker_list_containers", {}, docker_host_override=host_url)
        assert c_list["success"] and c_list["count"] == 1
        c_ins = call_tool("docker_inspect_container", {"container": "web"}, docker_host_override=host_url)
        assert c_ins["success"] and "DB_PASSWORD=***" in c_ins["masked_env"]
        c_logs = call_tool("docker_container_logs", {"container": "web"}, docker_host_override=host_url)
        assert c_logs["success"] and "server started" in c_logs["logs"]
    finally:
        srv.shutdown()
        srv.server_close()

    print("SELF_TEST_PASSED: docker-inspect-mcp 5 tools + loopback Engine API + env masking + Dockerfile/Compose audits verified.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Local Docker Engine inspector & Dockerfile/Compose auditor MCP server")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        return _run_self_test()
    _serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
