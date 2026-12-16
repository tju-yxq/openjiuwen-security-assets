# 漏洞审计与修复推演专家团（`autovulmine-audit-fix-team`）

> 来源：**AutoVulMine** 多智能体漏洞审计与修复推演架构 · 开源协议：**Apache-2.0**

本资产为 **openJiuwen 专家团（`agent-group`）**，将三名安全领域角色编排为端到端闭环流水线：

1. **`whitebox-security-auditor`（白盒安全审计专家）**：挖掘并证实可达的 `Source -> Sink` 漏洞，输出 CWE/CVSS 3.1 定级与基线失败红测用例。
2. **`patch-rehearsal-engineer`（修复推演工程师）**：生成最小化 unified diff 补丁，在隔离工作区完成红绿双回归验证并绑定 SHA-256 哈希。
3. **`evidence-review-verifier`（证据复核验收官）**：校验三阶段交接报文、哈希防漂移与影响面边界，签发 `APPROVED_FOR_DELIVERY` 或 `REJECTED_ROLLBACK`。

## 完整六类生态资产闭环

本专家团串联了 **openJiuwen Agentic Hub** 上 AutoVulMine 系列的全部六类资产：

- **专家团 Expert Team**：`漏洞审计与修复推演专家团`（本资产）
- **专家 Expert**：`白盒安全审计专家`（`whitebox-security-auditor`）
- **集群技能 SwarmSkill**：`漏洞修复推演集群技能`（`vuln-repair-rehearsal-swarm`）
- **技能 Skill**：`补丁双回归验证`（`patch-double-regression`）
- **插件 Plugin**：`Unified Diff Guard`（`unified-diff-guard`）
- **连接器 Connector**：`Patch Evidence Connector`（`patch-evidence-connector`）

## 内置三阶段交接校验器

```bash
# 运行内置三角色端到端交接演示与自测
python autovulmine-audit-fix-team/scripts/team_handoff_runner.py --demo

# 校验自定义三阶段交接报文 JSON
python autovulmine-audit-fix-team/scripts/team_handoff_runner.py --bundle ./handoff.json
```
