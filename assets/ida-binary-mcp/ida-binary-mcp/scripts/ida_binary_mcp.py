#!/usr/bin/env python3
"""Pure-Python stdlib IDA Pro RPC bridge & offline PE/ELF binary analysis MCP server.

Version: 1.0.0
Command dependency: python3 (Python >= 3.10, standard library only; zero external
software or third-party packages required to start or self-test).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "ida-binary-mcp", "version": "1.0.0"}
DEFAULT_IDA_RPC_URL = "http://127.0.0.1:13337/mcp"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_BINARY_BYTES = 50 * 1024 * 1024

PE_MACHINES = {0x014C: "x86", 0x8664: "x86_64", 0xAA64: "ARM64", 0x01C0: "ARM"}
ELF_MACHINES = {3: "x86", 40: "ARM", 62: "x86_64", 183: "ARM64", 243: "RISC-V"}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _read_binary(file_path: str) -> bytes:
    p = Path(file_path).expanduser().resolve()
    if not p.is_file():
        raise ValueError(f"binary file not found: {file_path}")
    size = p.stat().st_size
    if size > MAX_BINARY_BYTES:
        raise ValueError(f"binary file exceeds {MAX_BINARY_BYTES // (1024 * 1024)}MB limit")
    return p.read_bytes()


def parse_pe(data: bytes) -> dict[str, Any]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a valid PE file (missing MZ header)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("invalid PE signature")

    machine, num_sections, timestamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0] if opt_size >= 2 else 0
    is_pe32_plus = opt_magic == 0x20B
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0] if opt_size >= 20 else 0
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0] if opt_size >= 72 else 0

    sec_off = opt_off + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(min(num_sections, 64)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        chunk = data[raw_ptr : raw_ptr + raw_size] if raw_ptr + raw_size <= len(data) else b""
        ent = shannon_entropy(chunk)
        sections.append({
            "name": raw_name,
            "virtual_address": hex(vaddr),
            "virtual_size": vsize,
            "raw_size": raw_size,
            "entropy": ent,
            "high_entropy_packed_hint": ent >= 7.2 and raw_size >= 1024,
            "executable": bool(chars & 0x20000000),
            "writable": bool(chars & 0x80000000),
        })

    return {
        "format": "PE",
        "bits": 64 if is_pe32_plus else 32,
        "arch": PE_MACHINES.get(machine, hex(machine)),
        "entry_point_rva": hex(entry_rva),
        "timestamp": timestamp,
        "section_count": num_sections,
        "sections": sections,
        "hardening": {
            "aslr_dynamic_base": bool(dll_chars & 0x0040),
            "high_entropy_va": bool(dll_chars & 0x0020),
            "dep_nx_compat": bool(dll_chars & 0x0100),
            "guard_cf": bool(dll_chars & 0x4000),
        },
    }


def parse_elf(data: bytes) -> dict[str, Any]:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("not a valid ELF file")
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">"
    is_64 = ei_class == 2

    if is_64:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHH", data, 16)
        )
    else:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHH", data, 16)
        )

    nx_enabled: bool | None = None
    for i in range(min(e_phnum, 64)):
        poff = e_phoff + i * e_phentsize
        if poff + 8 > len(data):
            break
        p_type = struct.unpack_from(f"{endian}I", data, poff)[0]
        if p_type == 0x6474E551:  # PT_GNU_STACK
            p_flags = struct.unpack_from(f"{endian}I", data, poff + (4 if is_64 else 24))[0]
            nx_enabled = not bool(p_flags & 0x1)
            break

    return {
        "format": "ELF",
        "bits": 64 if is_64 else 32,
        "arch": ELF_MACHINES.get(e_machine, str(e_machine)),
        "elf_type": {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}.get(e_type, str(e_type)),
        "entry_point": hex(e_entry),
        "program_headers": e_phnum,
        "section_headers": e_shnum,
        "overall_entropy": shannon_entropy(data),
        "hardening": {
            "pie_or_shared": e_type == 3,
            "nx_stack": nx_enabled,
        },
    }


def inspect_binary(file_path: str) -> dict[str, Any]:
    data = _read_binary(file_path)
    sha256 = hashlib.sha256(data).hexdigest()
    if data[:2] == b"MZ":
        info = parse_pe(data)
    elif data[:4] == b"\x7fELF":
        info = parse_elf(data)
    else:
        info = {"format": "UNKNOWN", "overall_entropy": shannon_entropy(data)}
    info["file_size"] = len(data)
    info["sha256"] = sha256
    return info


def extract_strings(file_path: str, *, min_len: int = 6, contains: str = "", limit: int = 100) -> dict[str, Any]:
    data = _read_binary(file_path)
    min_l = max(4, min(min_len, 64))
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_l).encode("ascii") + rb",}")
    needle = contains.lower().strip()
    matches: list[str] = []
    for m in pattern.finditer(data):
        s = m.group(0).decode("ascii", errors="ignore")
        if needle and needle not in s.lower():
            continue
        matches.append(s[:200])
        if len(matches) >= max(1, min(limit, 300)):
            break
    return {"file_path": file_path, "min_len": min_l, "count": len(matches), "strings": matches}


def _ida_rpc(method: str, params: dict[str, Any] | None = None, rpc_url: str | None = None) -> dict[str, Any]:
    raw = (rpc_url or os.environ.get("IDA_RPC_URL") or DEFAULT_IDA_RPC_URL).strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"invalid IDA_RPC_URL: {raw!r}")
    if parsed.hostname.lower() not in LOOPBACK_HOSTS:
        raise ValueError("IDA_RPC_URL must point to loopback (127.0.0.1 / localhost)")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode("utf-8")
    req = urllib.request.Request(raw, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


TOOLS = [
    {
        "name": "inspect_binary_headers",
        "description": "Parse PE (.exe/.dll) or ELF binary headers, architecture, entry point, sections, and Shannon entropy offline.",
        "inputSchema": {
            "type": "object",
            "required": ["file_path"],
            "properties": {"file_path": {"type": "string"}},
        },
    },
    {
        "name": "extract_binary_strings",
        "description": "Extract printable ASCII strings from a binary file with optional length and substring filtering.",
        "inputSchema": {
            "type": "object",
            "required": ["file_path"],
            "properties": {
                "file_path": {"type": "string"},
                "min_len": {"type": "integer", "default": 6},
                "contains": {"type": "string", "default": ""},
                "limit": {"type": "integer", "default": 100},
            },
        },
    },
    {
        "name": "check_binary_hardening",
        "description": "Evaluate compile-time exploit mitigations (PE: ASLR/DEP/CFG; ELF: PIE/NX) offline.",
        "inputSchema": {
            "type": "object",
            "required": ["file_path"],
            "properties": {"file_path": {"type": "string"}},
        },
    },
    {
        "name": "ida_rpc_call",
        "description": "Send a JSON-RPC request to a running local loopback IDA Pro MCP plugin (default http://127.0.0.1:13337/mcp).",
        "inputSchema": {
            "type": "object",
            "required": ["method"],
            "properties": {"method": {"type": "string"}, "params": {"type": "object"}, "rpc_url": {"type": "string"}},
        },
    },
    {
        "name": "ida_decompile_function",
        "description": "Request pseudocode decompilation for a function name or hex address from a running local IDA Pro RPC server.",
        "inputSchema": {
            "type": "object",
            "required": ["target"],
            "properties": {"target": {"type": "string", "description": "Function name or hex address e.g. 0x401000"}, "rpc_url": {"type": "string"}},
        },
    },
]


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "inspect_binary_headers":
        return inspect_binary(str(args["file_path"]))
    if name == "extract_binary_strings":
        return extract_strings(
            str(args["file_path"]),
            min_len=int(args.get("min_len") or 6),
            contains=str(args.get("contains") or ""),
            limit=int(args.get("limit") or 100),
        )
    if name == "check_binary_hardening":
        info = inspect_binary(str(args["file_path"]))
        return {
            "format": info.get("format"),
            "arch": info.get("arch"),
            "bits": info.get("bits"),
            "sha256": info.get("sha256"),
            "hardening": info.get("hardening", {}),
        }
    if name == "ida_rpc_call":
        return _ida_rpc(str(args["method"]), args.get("params"), args.get("rpc_url"))
    if name == "ida_decompile_function":
        return _ida_rpc("decompile_function", {"target": str(args["target"])}, args.get("rpc_url"))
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
    assert handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})["result"]["serverInfo"]["name"] == "ida-binary-mcp"
    assert len(handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]) == 5

    # Test real ELF64 header parsing + string extraction
    with tempfile.TemporaryDirectory() as tmp:
        elf_path = Path(tmp) / "sample.elf"
        elf_hdr = (
            b"\x7fELF\x02\x01\x01" + b"\x00" * 9
            + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0x1040, 64, 0, 0, 64, 56, 1, 64, 0, 0)
            + struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16)
            + b"Hello_AutoVulMine_Binary_Test\x00"
        )
        elf_path.write_bytes(elf_hdr)
        elf_info = handle_tool_call("inspect_binary_headers", {"file_path": str(elf_path)})
        assert elf_info["format"] == "ELF" and elf_info["arch"] == "x86_64" and elf_info["hardening"]["nx_stack"] is True, elf_info
        strs = handle_tool_call("extract_binary_strings", {"file_path": str(elf_path), "contains": "AutoVulMine"})
        assert strs["count"] == 1, strs

    # Test loopback mock IDA Pro RPC bridge via standard HTTPServer
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _MockIda(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                self.rfile.read(length)
            body = b'{"jsonrpc":"2.0","id":1,"result":{"name":"main","pseudocode":"int main() { return 0; }"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: Any) -> None:
            return

    httpd = HTTPServer(("127.0.0.1", 0), _MockIda)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.handle_request, daemon=True).start()
    try:
        dec = handle_tool_call("ida_decompile_function", {"target": "main", "rpc_url": f"http://127.0.0.1:{port}/mcp"})
        assert "int main()" in dec["result"]["pseudocode"], dec
    finally:
        httpd.server_close()

    print("SELF_TEST_PASSED: ida-binary-mcp 5 tools + ELF64/hardening/strings + loopback IDA RPC verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="openJiuwen IDA Pro bridge & PE/ELF binary analysis MCP connector")
    parser.add_argument("--self-test", action="store_true", help="Run zero-dependency self-test")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
