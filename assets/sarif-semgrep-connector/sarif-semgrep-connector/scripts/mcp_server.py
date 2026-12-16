#!/usr/bin/env python3
"""Zero-dependency stdio MCP server for importing SARIF 2.1.0 and Semgrep JSON scans.

Origin: AutoVulMine scan import pipeline (Apache-2.0).
Implements JSON-RPC 2.0 over stdio (`initialize`, `tools/list`, `tools/call`)
with bounded input reading and normalized security finding output.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "sarif-semgrep-connector", "version": "1.0.1"}
MAX_REPORT_BYTES = 10 * 1024 * 1024
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _normalize_severity(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    if val in {"critical", "crit"}:
        return "critical"
    if val in {"error", "high"}:
        return "high"
    if val in {"warning", "warn", "medium", "moderate"}:
        return "medium"
    if val in {"note", "low"}:
        return "low"
    return "info"


def _extract_cwe(text: Any) -> str:
    if isinstance(text, list):
        for item in text:
            found = _extract_cwe(item)
            if found:
                return found
        return ""
    if isinstance(text, str):
        m = CWE_RE.search(text)
        if m:
            return m.group(0).upper()
    return ""


def _load_json_payload(payload: dict[str, Any] | str | None, file_path: str | None) -> dict[str, Any]:
    if file_path:
        p = Path(file_path).resolve()
        if not p.is_file():
            raise ValueError(f"report file not found: {file_path}")
        raw = p.read_bytes()
        if len(raw) > MAX_REPORT_BYTES:
            raise ValueError(f"report file exceeds {MAX_REPORT_BYTES} bytes limit")
        data = json.loads(raw.decode("utf-8"))
    elif isinstance(payload, str):
        if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
            raise ValueError("inline report payload exceeds size limit")
        data = json.loads(payload)
    elif isinstance(payload, dict):
        data = payload
    else:
        raise ValueError("provide either report_json or file_path")
    if not isinstance(data, dict):
        raise ValueError("report root must be a JSON object")
    return data


def parse_sarif(data: dict[str, Any], *, min_severity: str = "low", limit: int = 100) -> list[dict[str, Any]]:
    """Parse SARIF 2.1.0 runs/results into normalized AutoVulMine findings."""
    threshold = SEVERITY_ORDER.get(min_severity.lower(), 1)
    findings: list[dict[str, Any]] = []
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or "sarif")
        rules_by_id: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_by_id[str(rule["id"])] = rule

        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "unknown-rule")
            rule_meta = rules_by_id.get(rule_id) or {}
            props = rule_meta.get("properties") or {}
            res_props = res.get("properties") or {}
            sev_raw = (
                res_props.get("security-severity-label")
                or props.get("severity")
                or res.get("level")
                or (rule_meta.get("defaultConfiguration") or {}).get("level")
            )
            severity = _normalize_severity(str(sev_raw or ""))
            if SEVERITY_ORDER.get(severity, 0) < threshold:
                continue

            locs = res.get("locations") or []
            file_uri = ""
            start_line = 0
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                file_uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
                start_line = int((phys.get("region") or {}).get("startLine") or 0)

            msg = str((res.get("message") or {}).get("text") or "")
            cwe = (
                _extract_cwe(res_props.get("cwe"))
                or _extract_cwe(props.get("tags"))
                or _extract_cwe(rule_id)
                or _extract_cwe(msg)
            )
            findings.append({
                "source_tool": tool_name,
                "format": "sarif",
                "rule_id": rule_id,
                "severity": severity,
                "cwe": cwe or "CWE-UNKNOWN",
                "file_path": file_uri,
                "line": start_line,
                "message": msg[:500],
            })
            if len(findings) >= max(1, min(limit, 500)):
                return findings
    return findings


def parse_semgrep(data: dict[str, Any], *, min_severity: str = "low", limit: int = 100) -> list[dict[str, Any]]:
    """Parse Semgrep native --json results into normalized AutoVulMine findings."""
    threshold = SEVERITY_ORDER.get(min_severity.lower(), 1)
    findings: list[dict[str, Any]] = []
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        severity = _normalize_severity(str(extra.get("severity") or meta.get("impact") or ""))
        if SEVERITY_ORDER.get(severity, 0) < threshold:
            continue

        rule_id = str(item.get("check_id") or "semgrep-rule")
        msg = str(extra.get("message") or "")
        cwe = _extract_cwe(meta.get("cwe")) or _extract_cwe(rule_id) or _extract_cwe(msg)
        start_line = int((item.get("start") or {}).get("line") or 0)
        findings.append({
            "source_tool": "semgrep",
            "format": "semgrep_json",
            "rule_id": rule_id,
            "severity": severity,
            "cwe": cwe or "CWE-UNKNOWN",
            "file_path": str(item.get("path") or ""),
            "line": start_line,
            "message": msg[:500],
        })
        if len(findings) >= max(1, min(limit, 500)):
            return findings
    return findings


def summarize_findings(findings: list[dict[str, Any]], *, min_severity: str = "low") -> dict[str, Any]:
    threshold = SEVERITY_ORDER.get(min_severity.lower(), 1)
    dedup: dict[tuple[str, str, int], dict[str, Any]] = {}
    for f in findings:
        sev = _normalize_severity(str(f.get("severity") or ""))
        if SEVERITY_ORDER.get(sev, 0) < threshold:
            continue
        key = (str(f.get("rule_id") or ""), str(f.get("file_path") or ""), int(f.get("line") or 0))
        dedup.setdefault(key, dict(f, severity=sev))

    items = sorted(
        dedup.values(),
        key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), x["file_path"], x["line"]),
    )
    by_sev = Counter(x["severity"] for x in items)
    by_cwe = Counter(x["cwe"] for x in items)
    return {
        "total_unique_findings": len(items),
        "severity_counts": dict(by_sev),
        "cwe_counts": dict(by_cwe),
        "findings": items,
    }


def sample_sarif() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep-SARIF",
                        "rules": [
                            {
                                "id": "python.security.path-traversal",
                                "properties": {"severity": "high", "tags": ["security", "CWE-22"]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.security.path-traversal",
                        "level": "error",
                        "message": {"text": "User-controlled path reaches filesystem read without realpath boundary check."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/server/memory_rpc.py"},
                                    "region": {"startLine": 142},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def sample_semgrep() -> dict[str, Any]:
    return {
        "results": [
            {
                "check_id": "python.lang.security.ssrf-unvalidated-url",
                "path": "src/registry/agent_card.py",
                "start": {"line": 88},
                "extra": {
                    "severity": "ERROR",
                    "message": "Outbound HTTP fetch uses unvalidated user-supplied URL (CWE-918).",
                    "metadata": {"cwe": ["CWE-918: Server-Side Request Forgery"]},
                },
            }
        ]
    }


TOOLS = [
    {
        "name": "import_sarif_report",
        "description": "Import and normalize findings from a SARIF 2.1.0 JSON payload or file path (supports CodeQL, Semgrep --sarif, Bandit).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "report_json": {"description": "SARIF JSON object or string"},
                "file_path": {"type": "string", "description": "Local path to a .sarif/.json file"},
                "min_severity": {"type": "string", "default": "low"},
                "limit": {"type": "integer", "default": 100},
            },
        },
    },
    {
        "name": "import_semgrep_json",
        "description": "Import and normalize findings from a Semgrep native --json output payload or file path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "report_json": {"description": "Semgrep JSON object or string"},
                "file_path": {"type": "string", "description": "Local path to a semgrep json file"},
                "min_severity": {"type": "string", "default": "low"},
                "limit": {"type": "integer", "default": 100},
            },
        },
    },
    {
        "name": "summarize_scan_findings",
        "description": "Deduplicate, filter by severity, and summarize normalized findings (or built-in sample if findings omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "findings": {"type": "array", "items": {"type": "object"}},
                "min_severity": {"type": "string", "default": "low"},
            },
        },
    },
]


def handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "import_sarif_report":
        data = _load_json_payload(arguments.get("report_json"), arguments.get("file_path"))
        items = parse_sarif(
            data,
            min_severity=str(arguments.get("min_severity") or "low"),
            limit=int(arguments.get("limit") or 100),
        )
        return summarize_findings(items)

    if name == "import_semgrep_json":
        data = _load_json_payload(arguments.get("report_json"), arguments.get("file_path"))
        items = parse_semgrep(
            data,
            min_severity=str(arguments.get("min_severity") or "low"),
            limit=int(arguments.get("limit") or 100),
        )
        return summarize_findings(items)

    if name == "summarize_scan_findings":
        raw_items = arguments.get("findings")
        if raw_items is None:
            raw_items = parse_sarif(sample_sarif()) + parse_semgrep(sample_semgrep())
        return summarize_findings(raw_items, min_severity=str(arguments.get("min_severity") or "low"))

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
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            res = handle_tool_call(tool_name, tool_args)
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
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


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
    init_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "sarif-semgrep-connector"

    list_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp and len(list_resp["result"]["tools"]) == 3

    sarif_resp = handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "import_sarif_report", "arguments": {"report_json": sample_sarif()}},
    })
    sarif_data = json.loads(sarif_resp["result"]["content"][0]["text"])
    assert sarif_data["total_unique_findings"] == 1 and sarif_data["cwe_counts"].get("CWE-22") == 1

    sg_resp = handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "import_semgrep_json", "arguments": {"report_json": sample_semgrep()}},
    })
    sg_data = json.loads(sg_resp["result"]["content"][0]["text"])
    assert sg_data["total_unique_findings"] == 1 and sg_data["cwe_counts"].get("CWE-918") == 1

    print("SELF_TEST_PASSED: MCP initialize/tools/list/import_sarif_report/import_semgrep_json verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AutoVulMine SARIF & Semgrep stdio MCP connector")
    parser.add_argument("--self-test", action="store_true", help="Run built-in MCP & parser self-test")
    parser.add_argument("--demo", action="store_true", help="Print combined sample SARIF+Semgrep summary")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.demo:
        combined = handle_tool_call("summarize_scan_findings", {})
        print(json.dumps(combined, ensure_ascii=False, indent=2))
        return 0
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
