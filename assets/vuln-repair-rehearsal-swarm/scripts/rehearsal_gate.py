#!/usr/bin/env python3
"""Deterministic approval gate for AutoVulMine Vuln Repair Rehearsal Swarm.

Evaluates structured rehearsal evidence produced across the auditor ->
rehearsalist -> verifier pipeline using only the Python standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_MAX_FILES = 6
DEFAULT_MAX_LINES = 250


@dataclass(frozen=True)
class GateVerdict:
    finding_id: str
    decision: str  # APPROVED_FOR_DELIVERY | NEEDS_EVIDENCE | REJECTED_ROLLBACK
    passed_checks: list[str]
    failed_checks: list[str]
    missing_evidence: list[str]
    summary: str


def _is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_RE.match(value.strip().lower()))


def evaluate_evidence(
    payload: dict[str, Any],
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_lines: int = DEFAULT_MAX_LINES,
) -> GateVerdict:
    """Evaluate a rehearsal evidence payload against hard security/quality gates."""
    finding_id = str(payload.get("finding_id") or "UNKNOWN")
    passed: list[str] = []
    failed: list[str] = []
    missing: list[str] = []

    # 1. Hash integrity (anti-TOCTOU / patch-drift check)
    base_hash = payload.get("baseline_sha256")
    expected_base = payload.get("expected_baseline_sha256") or base_hash
    patched_hash = payload.get("patched_sha256")
    if not _is_valid_sha256(base_hash) or not _is_valid_sha256(patched_hash):
        missing.append("valid 64-hex baseline_sha256 and patched_sha256 required")
    elif str(base_hash).lower() != str(expected_base).lower():
        failed.append("baseline_sha256 drift detected (TOCTOU mismatch)")
    elif str(base_hash).lower() == str(patched_hash).lower():
        failed.append("patched_sha256 equals baseline_sha256 (no effective patch)")
    else:
        passed.append("hash_binding_verified")

    # 2. Red-Green behavioral proof
    red_before = payload.get("red_before")
    green_after = payload.get("green_after")
    if red_before is None or green_after is None:
        missing.append("red_before and green_after booleans required")
    elif red_before is not True:
        missing.append("baseline reproduction test did not fail (red_before != true)")
    elif green_after is not True:
        failed.append("security test still fails after patch (green_after != true)")
    else:
        passed.append("red_green_flip_verified")

    # 3. Double regression parity
    reg_passed = payload.get("regression_passed")
    reg_total = payload.get("regression_tests_run", 0)
    if reg_passed is None or not isinstance(reg_total, int) or reg_total <= 0:
        missing.append("regression_passed and positive regression_tests_run required")
    elif reg_passed is not True:
        failed.append("existing regression test suite failed after patch")
    else:
        passed.append(f"regression_suite_passed ({reg_total} tests)")

    # 4. Blast-radius bounds
    changed_files = payload.get("changed_files")
    changed_lines = payload.get("changed_lines")
    if not isinstance(changed_files, list) or not changed_files:
        missing.append("non-empty changed_files list required")
    elif len(changed_files) > max_files:
        failed.append(f"changed_files count {len(changed_files)} exceeds limit {max_files}")
    else:
        passed.append(f"file_scope_bounded ({len(changed_files)} files)")

    if not isinstance(changed_lines, int) or changed_lines <= 0:
        missing.append("positive integer changed_lines required")
    elif changed_lines > max_lines:
        failed.append(f"changed_lines {changed_lines} exceeds limit {max_lines}")
    else:
        passed.append(f"line_churn_bounded ({changed_lines} lines)")

    # 5. Sensitive path guard (reject accidental secrets / workflow tampering)
    if isinstance(changed_files, list):
        forbidden = [
            f for f in changed_files
            if any(tok in str(f).replace("\\", "/").lower() for tok in (".env", "id_rsa", ".pem", ".github/workflows/"))
        ]
        if forbidden:
            failed.append(f"forbidden sensitive paths modified: {forbidden}")
        else:
            passed.append("sensitive_path_guard_clean")

    if failed:
        decision = "REJECTED_ROLLBACK"
        summary = f"Rejected ({len(failed)} hard gate failures); discard candidate worktree."
    elif missing:
        decision = "NEEDS_EVIDENCE"
        summary = f"Incomplete evidence ({len(missing)} missing items); return to rehearsalist."
    else:
        decision = "APPROVED_FOR_DELIVERY"
        summary = f"All {len(passed)} gates passed; safe for human approval and PR delivery."

    return GateVerdict(
        finding_id=finding_id,
        decision=decision,
        passed_checks=passed,
        failed_checks=failed,
        missing_evidence=missing,
        summary=summary,
    )


def example_payload() -> dict[str, Any]:
    return {
        "finding_id": "AVM-2026-001",
        "cwe": "CWE-78",
        "cvss": 9.8,
        "expected_baseline_sha256": "a" * 64,
        "baseline_sha256": "a" * 64,
        "patched_sha256": "b" * 64,
        "red_before": True,
        "green_after": True,
        "regression_passed": True,
        "regression_tests_run": 18,
        "changed_files": [
            "src/channel/whatsapp_connect.py",
            "tests/unit/test_whatsapp_bridge_command_security.py",
        ],
        "changed_lines": 42,
    }


def run_self_test() -> int:
    # Case 1: clean approval
    v_ok = evaluate_evidence(example_payload())
    assert v_ok.decision == "APPROVED_FOR_DELIVERY", v_ok

    # Case 2: missing baseline red proof -> NEEDS_EVIDENCE
    p_missing = dict(example_payload(), red_before=False)
    v_miss = evaluate_evidence(p_missing)
    assert v_miss.decision == "NEEDS_EVIDENCE", v_miss

    # Case 3: TOCTOU baseline drift -> REJECTED_ROLLBACK
    p_drift = dict(example_payload(), baseline_sha256="c" * 64)
    v_drift = evaluate_evidence(p_drift)
    assert v_drift.decision == "REJECTED_ROLLBACK", v_drift

    # Case 4: regression failure -> REJECTED_ROLLBACK
    p_reg = dict(example_payload(), regression_passed=False)
    v_reg = evaluate_evidence(p_reg)
    assert v_reg.decision == "REJECTED_ROLLBACK", v_reg

    print("SELF_TEST_PASSED: 4/4 gate scenarios verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AutoVulMine rehearsal gate evaluator")
    parser.add_argument("--input", type=Path, help="Path to rehearsal evidence JSON file")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-lines", type=int, default=DEFAULT_MAX_LINES)
    parser.add_argument("--example", action="store_true", help="Print sample evidence JSON")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification tests")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.example:
        print(json.dumps(example_payload(), indent=2, ensure_ascii=False))
        return 0
    if not args.input:
        parser.error("provide --input <file.json>, --example, or --self-test")

    data = json.loads(args.input.read_text(encoding="utf-8"))
    verdict = evaluate_evidence(data, max_files=args.max_files, max_lines=args.max_lines)
    print(json.dumps(asdict(verdict), indent=2, ensure_ascii=False))
    return 0 if verdict.decision == "APPROVED_FOR_DELIVERY" else 2


if __name__ == "__main__":
    raise SystemExit(main())
