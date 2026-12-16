# 漏洞审计与修复推演专家团

三角色闭环专家团，覆盖「白盒漏洞发现 → 隔离修复推演 → 审批门控验收」完整链路。

## 三阶段交接契约

| 阶段 | 产出角色 | 消费角色 | 必填交接字段 |
|---|---|---|---|
| Stage 1 (`finding`) | `whitebox-security-auditor` | `patch-rehearsal-engineer` | `finding_id`、`cwe`、`cvss_score`、`source`、`sink`、`baseline_red_test` |
| Stage 2 (`rehearsal`) | `patch-rehearsal-engineer` | `evidence-review-verifier` | `finding_id`、`baseline_sha256`、`patched_sha256`、`changed_files`、`poc_green_after`、`regression_passed` |
| Stage 3 (`verdict`) | `evidence-review-verifier` | 人工审批 / PR 交付 | `finding_id`、`evidence_grade`（`verified_fixed`）、`decision`（`APPROVED_FOR_DELIVERY` / `REJECTED_ROLLBACK`） |

运行 `python scripts/team_handoff_runner.py --demo` 可本地验证完整三阶段交接闭环。
