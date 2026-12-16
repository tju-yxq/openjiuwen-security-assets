#!/usr/bin/env python3
"""Three-role handoff validator for AutoVulMine Audit & Fix Team.

Verifies the stage-to-stage handoff contract across:
  Stage 1: whitebox-security-auditor  -> finding
  Stage 2: patch-rehearsal-engineer   -> rehearsal
  Stage 3: evidence-review-verifier   -> verdict
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_team_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    finding = bundle.get("finding") or {}
    rehearsal = bundle.get("rehearsal") or {}
    verdict = bundle.get("verdict") or {}

    # Stage 1 checks
    for k in ("finding_id", "cwe", "cvss_score", "source", "sink", "baseline_red_test"):
        if not finding.get(k):
            errors.append(f"stage1(finding) missing {k}")

    # Stage 2 checks
    for k in ("finding_id", "baseline_sha256", "patched_sha256", "changed_files"):
        if not rehearsal.get(k):
            errors.append(f"stage2(rehearsal) missing {k}")
    if finding.get("finding_id") and rehearsal.get("finding_id") != finding.get("finding_id"):
        errors.append("stage2 finding_id does not match stage1")

    base_sha = str(rehearsal.get("baseline_sha256") or "").lower()
    patch_sha = str(rehearsal.get("patched_sha256") or "").lower()
    if not SHA256_RE.match(base_sha) or not SHA256_RE.match(patch_sha):
        errors.append("stage2 requires valid 64-hex baseline_sha256 and patched_sha256")
    elif base_sha == patch_sha:
        errors.append("stage2 patched_sha256 identical to baseline_sha256")

    if rehearsal.get("poc_green_after") is not True:
        errors.append("stage2 poc_green_after must be true")
    if rehearsal.get("regression_passed") is not True:
        errors.append("stage2 regression_passed must be true")

    # Stage 3 checks
    if finding.get("finding_id") and verdict.get("finding_id") != finding.get("finding_id"):
        errors.append("stage3 finding_id does not match stage1")
    decision = verdict.get("decision")
    if decision not in {"APPROVED_FOR_DELIVERY", "REJECTED_ROLLBACK"}:
        errors.append("stage3 decision must be APPROVED_FOR_DELIVERY or REJECTED_ROLLBACK")
    if decision == "APPROVED_FOR_DELIVERY" and errors:
        errors.append("cannot approve delivery while prior stage checks failed")

    return {
        "valid": len(errors) == 0,
        "finding_id": finding.get("finding_id"),
        "decision": decision if not errors else "BLOCKED",
        "errors": errors,
    }


def demo_bundle() -> dict[str, Any]:
    return {
        "finding": {
            "finding_id": "AVM-DEMO-001",
            "cwe": "CWE-22",
            "cvss_score": 7.5,
            "source": "RPC memory.edit(project_dir, file_path)",
            "sink": "Path(project_dir) / file_path read without realpath containment",
            "baseline_red_test": "pytest tests/unit/test_memory_rpc_security.py -> FAILED (traversal read succeeded)",
        },
        "rehearsal": {
            "finding_id": "AVM-DEMO-001",
            "baseline_sha256": "1" * 64,
            "patched_sha256": "2" * 64,
            "changed_files": ["memory_rpc.py", "tests/unit/test_memory_rpc_security.py"],
            "poc_green_after": True,
            "regression_passed": True,
        },
        "verdict": {
            "finding_id": "AVM-DEMO-001",
            "evidence_grade": "verified_fixed",
            "decision": "APPROVED_FOR_DELIVERY",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AutoVulMine 3-role team handoff validator")
    parser.add_argument("--bundle", type=Path, help="Path to 3-stage handoff JSON bundle")
    parser.add_argument("--demo", action="store_true", help="Run built-in 3-stage handoff demo")
    args = parser.parse_args(argv)

    if args.demo:
        res = validate_team_bundle(demo_bundle())
        assert res["valid"] is True and res["decision"] == "APPROVED_FOR_DELIVERY", res
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if not args.bundle:
        parser.error("provide --bundle <file.json> or --demo")

    data = json.loads(args.bundle.read_text(encoding="utf-8"))
    res = validate_team_bundle(data)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
