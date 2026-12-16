---
name: vuln-repair-rehearsal-swarm
description: "面向 JiuwenSwarm 的多 Agent 漏洞修复推演集群技能：串联漏洞定界、最小候选补丁生成、隔离红绿双回归验证与 SHA-256 防漂移审批门控，实现可回退、可验收的自动化安全修复闭环。"
kind: swarm-skill
roles:
  - id: auditor
  - id: rehearsalist
  - id: verifier
---

# 漏洞修复推演集群技能（Vuln Repair Rehearsal Swarm）

> 来源：**AutoVulMine** 修复推演闭环模块（`rehearsal/`） · 开源协议：**Apache-2.0**

本集群技能面向 **openJiuwen JiuwenSwarm** 多智能体协作场景，将「漏洞确认 → 最小补丁生成 → 隔离双回归 → 审批门控与回退」固化为三角色协同流水线，在不污染主工作区的前提下产出可验证、可交付的安全修复补丁。

## 与 Agentic Hub 已有资产的联动

本集群技能与 **openJiuwen Agentic Hub** 上 AutoVulMine 系列资产天然协同：

- **Skill**：`补丁双回归验证`（`patch-double-regression`）—— 在独立基线与候选副本中执行红绿回归验证
- **插件 Plugin**：`Unified Diff Guard`（`unified-diff-guard`）—— 严格 unified diff 解析与 SHA-256 哈希绑定防漂移
- **连接器 Connector**：`Patch Evidence Connector`（`patch-evidence-connector`）—— 读取有界补丁回归证据摘要

## 三角色分工与交接产物

| 角色 ID | 核心职责 | 必交产物 |
|---|---|---|
| `auditor` | 核实完整 `Source -> Sink` 数据流、CWE 与 CVSS 3.1 评分，并提供在漏洞基线上稳定失败的最小红测用例（PoC）。 | 结构化漏洞线索 JSON（`finding_id`、`cwe`、`cvss`、`target_files`、`red_test_cmd`） |
| `rehearsalist` | 生成 1–2 个最小化 unified diff 候选补丁，在隔离副本/worktree 中执行安全 PoC 复测与原有单测回归。 | 推演证据 JSON（含 `baseline_sha256`、`patched_sha256`、`diff_stats`、`red_before`、`green_after`、`regression_passed`） |
| `verifier` | 运行确定性门控脚本 `scripts/rehearsal_gate.py`，核验防 TOCTOU 哈希一致、红绿翻转、零回归退化与改动范围上限，输出最终裁决。 | 门控裁决报告：`APPROVED_FOR_DELIVERY` / `NEEDS_EVIDENCE` / `REJECTED_ROLLBACK` |

## 五阶段修复推演流程

1. **定界与基线锁定（`auditor`）**：记录目标文件基线 SHA-256 哈希，确认最小复现用例在未修复基线上稳定失败（`red_before = true`）。
2. **最小候选补丁生成（`rehearsalist`）**：只修改必要的边界/校验逻辑并补充单测，严禁无关重构，改动文件数与行数受门控上限约束。
3. **隔离双回归验证（`rehearsalist`）**：在隔离副本中同时验证（a）安全用例由红转绿（`green_after = true`），（b）既有单测零退化（`regression_passed = true`）。
4. **确定性门控裁决（`verifier`）**：执行 `python scripts/rehearsal_gate.py --input <evidence.json>` 完成全部硬门控校验。
5. **审批交付与安全回退（`verifier`）**：仅 `APPROVED_FOR_DELIVERY` 允许进入人工批准或上游 PR 提交流程；`REJECTED_ROLLBACK` 立即丢弃候选工作区并保留证据日志。

## 内置可执行门控脚本

本技能内置零第三方依赖的 Python 3.11+ 门控工具（`scripts/rehearsal_gate.py`）：

```bash
# 运行内置自测（覆盖 APPROVED / NEEDS_EVIDENCE / REJECTED 三类路径）
python scripts/rehearsal_gate.py --self-test

# 导出示例推演证据 JSON
python scripts/rehearsal_gate.py --example > sample_evidence.json

# 对真实推演证据执行门控裁决
python scripts/rehearsal_gate.py --input sample_evidence.json
```
