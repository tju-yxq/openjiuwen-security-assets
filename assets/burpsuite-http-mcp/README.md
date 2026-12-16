# Burp Suite 与 HTTP 报文审计连接器（`burpsuite-http-mcp`）

> **当前版本**：`v1.0.0` · **适配生态**：openJiuwen / JiuwenSwarm · **开源协议**：Apache-2.0

本资产为 **openJiuwen 连接器（`agent-mcp` / `stdio-mcp`）**，采用「**离线纯标准库开箱即用 + 在线本机回环桥接**」双模架构，面向授权 Web 安全测试与代码审计场景提供标准 MCP 报文分析能力。

## 运行环境、指令依赖与版本信息

| 项目 | 要求与说明 |
|---|---|
| **资产版本** | `v1.0.0` |
| **指令依赖** | `python3`（`mcp.json` 默认启动指令为 `python3 scripts/burpsuite_mcp.py`，请确保 `python3` 已加入系统 `PATH`） |
| **Python 版本** | `Python >= 3.10`（已在 Python 3.11 / 3.12 环境下验证通过） |
| **启动期外部软件依赖** | **无**（启动、离线报文/XML/JWT/Diff 审计及内置 `--self-test` 均不依赖 Burp Suite、Java 或任何外部软件） |
| **第三方 Python 包依赖** | **无**（100% 仅使用 Python 标准库：`argparse`、`base64`、`difflib`、`html`、`json`、`os`、`pathlib`、`re`、`socket`、`sys`、`urllib`、`xml.etree.ElementTree` 等） |
| **在线桥接（运行时可选）** | 如需对接本机运行中的 Burp Suite MCP 桥接服务，可配置环境变量 `BURP_BRIDGE_URL`（默认 `http://127.0.0.1:9876`，严格限制本机回环地址防 SSRF）。 |

## 提供的 6 个 MCP 工具

| 工具名称 | 功能说明 |
|---|---|
| `parse_burp_xml` | 解析 Burp Suite 导出的 XML 历史记录（自动 Base64 解码请求与响应，提取主机、方法、URL、状态码与报文摘要）。 |
| `audit_http_message` | 审计原始 HTTP 请求/响应的安全头（CSP/HSTS/X-Frame-Options/X-Content-Type-Options）、CORS 策略与 `Set-Cookie` 安全属性。 |
| `decode_jwt_token` | 解码 JWT Header 与 Payload，检查 `alg: none`、过期时间（`exp`）等常见认证配置风险。 |
| `transform_codec` | 常用安全编解码（URL / Base64 / HTML 实体编解码）。 |
| `diff_http_responses` | 对比两条 HTTP 响应的状态码、响应头差异与正文统一 Diff，辅助识别越权/IDOR 行为差异。 |
| `burp_bridge_call` | 通过本机回环端口（默认 `127.0.0.1:9876`）向运行中的 Burp Suite MCP 桥接插件发起 JSON-RPC 调用。 |

## 环境检查与快速自测

```bash
# 1. 检查 python3 指令与版本（需 >= 3.10）
python3 --version

# 2. 运行内置端到端自测（覆盖全部 6 个工具 + 回环模拟 Burp 桥接，无需安装 Burp Suite）
python3 burpsuite-http-mcp/scripts/burpsuite_mcp.py --self-test
```
