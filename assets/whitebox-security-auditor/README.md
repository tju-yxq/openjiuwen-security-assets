# 白盒安全审计专家（`whitebox-security-auditor`）

> 来源：**AutoVulMine** 证据分级白盒安全审计体系 · 开源协议：**Apache-2.0**

本资产为 **openJiuwen 专家模板（`agent-template`）**，专注于源码级安全漏洞挖掘、`Source -> Sink` 可达性验证、CWE/CVSS 3.1 标准化评分与最小无害化红绿复现用例编写。

## 资产内容

- `whitebox-security-auditor/manifest.json`：标准 `agent_template` 资产清单。
- `whitebox-security-auditor/persona/persona.md`：白盒安全审计专家人设与行为纪律（严格区分 `static_only` 与 `confirmed` 证据等级，强制精确文件行号与反误报核验）。
- `whitebox-security-auditor/scripts/sink_prescan.py`：零第三方依赖的 Python AST 高危 Sink 预检器与漏洞证据 JSON 契约校验脚本。

## 快速验证

```bash
# 运行内置自测
python whitebox-security-auditor/scripts/sink_prescan.py --self-test

# 对任意 Python 仓库执行高危 Sink AST 预检
python whitebox-security-auditor/scripts/sink_prescan.py --target ./path/to/repo
```

## 生态联动

可与 Agentic Hub 上的 `Unified Diff Guard`（插件）、`补丁双回归验证`（Skill）、`Patch Evidence Connector`（连接器）及 `漏洞修复推演集群技能`（SwarmSkill）无缝衔接。
