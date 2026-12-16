# SARIF 与 Semgrep 扫描导入连接器（`sarif-semgrep-connector`）

> **当前版本**：`v1.0.1` · **来源**：AutoVulMine 静态扫描导入模块 · **开源协议**：Apache-2.0

本资产为 **openJiuwen 连接器（`agent-mcp` / `stdio-mcp`）**，提供标准 MCP（JSON-RPC 2.0 over stdio）服务端，用于直接解析、归一化并汇总 SARIF 2.1.0 与 Semgrep JSON 格式的安全扫描报告。

## 运行环境、指令依赖与版本信息

| 项目 | 要求与说明 |
|---|---|
| **资产版本** | `v1.0.1` |
| **指令依赖** | `python3`（`mcp.json` 中默认启动指令为 `python3 scripts/mcp_server.py`，请确保 `python3` 已加入系统 `PATH`） |
| **Python 版本** | `Python >= 3.10`（已在 Python 3.11 / 3.12 环境下验证通过） |
| **外部软件依赖** | **无**（启动与运行完全不依赖 Semgrep CLI、CodeQL 等任何外部软件） |
| **第三方 Python 包依赖** | **无**（100% 仅使用 Python 标准库：`argparse`、`collections`、`json`、`pathlib`、`re`、`sys`、`typing`） |

### 环境检查与定位

若启动异常，可在终端执行以下命令快速定位：

```bash
# 1. 检查 python3 指令与版本（需 >= 3.10）
python3 --version

# 2. 运行内置 MCP JSON-RPC 2.0 与双格式解析自测（不依赖任何外部软件）
python3 sarif-semgrep-connector/scripts/mcp_server.py --self-test

# 3. 查看内置示例报告的归一化汇总输出
python3 sarif-semgrep-connector/scripts/mcp_server.py --demo
```

## 提供的 MCP 工具

| 工具名称 | 功能说明 |
|---|---|
| `import_sarif_report` | 纯 Python 解析标准 **SARIF 2.1.0** JSON 文本或文件，提取规则、CWE、文件行号与归一化严重度（无需安装外部扫描器）。 |
| `import_semgrep_json` | 纯 Python 解析 **Semgrep 原生 JSON** 文本或文件，提取 `check_id`、`severity`、`cwe`、`path`、`start.line`、`message` 并归一化（无需安装 Semgrep CLI）。 |
| `summarize_scan_findings` | 按严重度阈值过滤、按规则/文件去重汇总（省略输入时直接运行内置示例数据），输出可供 `白盒安全审计专家` 与 `漏洞修复推演集群技能` 消费的结构化线索。 |

## 版本记录

- **`v1.0.1`**：在描述与 README 中明确注明 `python3` 指令依赖、`Python >= 3.10` 版本要求及「纯标准库、启动与运行不依赖外部软件」说明，便于用户使用与问题定位。
- **`v1.0.0`**：首发版本，实现零依赖 stdio MCP 服务端与 SARIF/Semgrep 双格式导入汇总工具。
