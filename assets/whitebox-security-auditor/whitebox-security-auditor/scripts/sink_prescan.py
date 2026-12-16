#!/usr/bin/env python3
"""Python AST security sink prescanner & finding contract validator.

Zero-dependency utility bundled with the AutoVulMine Whitebox Security Auditor
expert template (Apache-2.0).
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".tox", "dist", "build"}
CWE_RE = re.compile(r"^CWE-\d+$")
CVSS_RE = re.compile(r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$")


@dataclass(frozen=True)
class SinkHit:
    file: str
    line: int
    rule_id: str
    cwe: str
    severity_hint: str
    symbol: str
    detail: str


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _kw_is_true(call: ast.Call, name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _has_kw(call: ast.Call, name: str) -> bool:
    return any(kw.arg == name for kw in call.keywords)


def scan_python_source(source: str, file_label: str) -> list[SinkHit]:
    """Scan Python source code via AST for common high-risk security sinks."""
    try:
        tree = ast.parse(source, filename=file_label)
    except SyntaxError:
        return []

    hits: list[SinkHit] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        sym = _dotted_name(node.func)
        line = getattr(node, "lineno", 1)

        if sym in {"os." + "system", "os." + "popen"} or sym.endswith(".create_subprocess_" + "shell"):
            hits.append(SinkHit(file_label, line, "CMD_SHELL_EXEC", "CWE-78", "critical", sym,
                                "Shell command execution sink; verify command is not attacker-controlled."))
        elif sym in {"subprocess." + "run", "subprocess." + "Popen", "subprocess." + "call", "subprocess." + "check_output"} and _kw_is_true(node, "shell"):
            hits.append(SinkHit(file_label, line, "SUBPROCESS_SHELL_TRUE", "CWE-78", "critical", sym,
                                "subprocess invoked with shell flag enabled; replace with argv list."))
        elif sym in {"ev" + "al", "ex" + "ec"}:
            hits.append(SinkHit(file_label, line, "DYNAMIC_CODE_EXEC", "CWE-94", "critical", sym,
                                "Dynamic code evaluation sink; check for sandbox escape or untrusted input."))
        elif sym in {"pickle." + "loads", "pickle." + "load", "marshal." + "loads"}:
            hits.append(SinkHit(file_label, line, "UNSAFE_DESERIALIZATION", "CWE-502", "high", sym,
                                "Unsafe deserialization sink; untrusted bytes can lead to arbitrary code execution."))
        elif sym == "yaml." + "load" and not _has_kw(node, "Loader"):
            hits.append(SinkHit(file_label, line, "UNSAFE_YAML_LOAD", "CWE-502", "high", sym,
                                "yaml.load without explicit SafeLoader; use yaml.safe_load."))
        elif sym.endswith(".from_pretrained") and _kw_is_true(node, "trust_remote_code"):
            hits.append(SinkHit(file_label, line, "TRUST_REMOTE_CODE", "CWE-94", "high", sym,
                                "from_pretrained with remote code execution enabled."))
        elif sym in {"os.unlink", "os.remove", "shutil.rmtree"}:
            hits.append(SinkHit(file_label, line, "FILE_DELETE_SINK", "CWE-22", "medium", sym,
                                "Filesystem deletion sink; verify path containment with realpath before deletion."))
    return hits


def scan_path(target: Path) -> list[SinkHit]:
    hits: list[SinkHit] = []
    if target.is_file():
        return scan_python_source(target.read_text(encoding="utf-8", errors="ignore"), str(target))
    for path in sorted(target.rglob("*.py")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        rel = str(path.relative_to(target)).replace("\\", "/")
        hits.extend(scan_python_source(path.read_text(encoding="utf-8", errors="ignore"), rel))
    return hits


def validate_finding(payload: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate that an audit finding meets AutoVulMine evidence contract."""
    errors: list[str] = []
    for key in ("finding_id", "title", "cwe", "cvss_score", "cvss_vector", "evidence_grade", "source", "sink", "repro_steps"):
        if key not in payload or payload[key] in (None, "", []):
            errors.append(f"missing required field: {key}")

    cwe = str(payload.get("cwe") or "")
    if cwe and not CWE_RE.match(cwe):
        errors.append(f"invalid CWE format: {cwe!r}")

    vec = str(payload.get("cvss_vector") or "")
    if vec and not CVSS_RE.match(vec):
        errors.append(f"invalid CVSS 3.1 vector: {vec!r}")

    score = payload.get("cvss_score")
    if score is not None and (not isinstance(score, (int, float)) or not (0.0 <= float(score) <= 10.0)):
        errors.append(f"cvss_score out of range 0.0-10.0: {score!r}")

    grade = payload.get("evidence_grade")
    if grade not in {"static_only", "confirmed"}:
        errors.append("evidence_grade must be 'static_only' or 'confirmed'")

    return (len(errors) == 0), errors


def run_self_test() -> int:
    sample_code = (
        "import os, yaml\n"
        "def bad(path, data):\n"
        "    os.unlink(path)\n"
        "    return yaml.load(data)\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "vuln_sample.py"
        p.write_text(sample_code, encoding="utf-8")
        hits = scan_path(Path(tmp))
        rule_ids = {h.rule_id for h in hits}
        assert "FILE_DELETE_SINK" in rule_ids, hits
        assert "UNSAFE_YAML_LOAD" in rule_ids, hits

    ok, errs = validate_finding({
        "finding_id": "AVM-TEST-1",
        "title": "OS Command Injection in bridge startup",
        "cwe": "CWE-78",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "evidence_grade": "confirmed",
        "source": "WebSocket channel.whatsapp.set_conf(bridge_command)",
        "sink": "asyncio.create_subprocess_shell(command)",
        "repro_steps": ["Send bridge_command='echo ok; id'", "Observe shell metacharacter execution"],
    })
    assert ok and not errs, errs
    print(f"SELF_TEST_PASSED: detected {len(hits)} sinks and validated finding contract.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AutoVulMine Whitebox AST sink prescanner")
    parser.add_argument("--target", type=Path, help="Python file or repository directory to scan")
    parser.add_argument("--validate-finding", type=Path, help="Finding JSON file to validate")
    parser.add_argument("--self-test", action="store_true", help="Run built-in self-test")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.validate_finding:
        data = json.loads(args.validate_finding.read_text(encoding="utf-8"))
        ok, errs = validate_finding(data)
        print(json.dumps({"valid": ok, "errors": errs}, indent=2, ensure_ascii=False))
        return 0 if ok else 2
    if args.target:
        hits = scan_path(args.target)
        print(json.dumps([asdict(h) for h in hits], indent=2, ensure_ascii=False))
        return 0

    parser.error("provide --target <path>, --validate-finding <file.json>, or --self-test")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
