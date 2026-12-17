# openJiuwen Security & Developer Assets (`openjiuwen-security-assets`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

面向 **openJiuwen Agentic Hub** 与 **JiuwenSwarm** 生态的开源安全审计、漏洞情报与开发效率资产集合。  
全部 9 个资产均采用 **纯 Python 3.10+ 标准库实现（零第三方依赖、无需预装外部软件即可启动和自检）**，并提供完整的离线自检（`--self-test` / `--demo`）与 GitHub Actions CI 验证。

---

## 资产清单（14 项 · 覆盖 Connector / SwarmSkill / Expert / Expert Team）

| # | 资产名称 | ID | 类型 | 版本 | Agentic Hub 链接 | 核心能力 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | SARIF 与 Semgrep 扫描导入连接器 | `sarif-semgrep-connector` | Connector (`agent-mcp`) | `v1.0.1` | [Hub 页面](https://agentichub.openjiuwen.com/assets/d4162def8c97491abcc80724ded097c5?version=1.0.1) | 解析 SARIF v2.1.0 与 Semgrep JSON，输出去重与 CWE/严重度分诊 |
| 2 | Chrome 浏览器 CDP 调试与安全连接器 | `chrome-cdp-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/5c43e5328a99459482625e9c19795b28?version=1.0.0) | 纯 stdlib RFC6455 WebSocket 直连本地 Chrome CDP（9 工具 + 安全头检查） |
| 3 | Overleaf 与 LaTeX 论文协作连接器 | `overleaf-latex-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/8952f6de5922423d8c81c50c3f8f1af7?version=1.0.0) | 本地/Git 同步 LaTeX 章节提取、BibTeX 引用校验与路径越界防护（7 工具） |
| 4 | CVE 与 OSV 开源漏洞情报连接器 | `cve-osv-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/38c176f8bc2f4f0eaa4f4ae73a3b9739?version=1.0.0) | CVE / GHSA / OSV 漏洞查询与 `requirements.txt` 依赖批量审计（4 工具） |
| 5 | Burp Suite 与 HTTP 报文审计连接器 | `burpsuite-http-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/65bb2ddf9a9f44c5888e21a68fac0c0f?version=1.0.0) | 原始 HTTP 请求/响应安全审计、JWT 解码、Burp XML 解析与本机桥接（6 工具） |
| 6 | IDA Pro 桥接与二进制逆向分析连接器 | `ida-binary-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/30f1661d73c942e8b4f6809ae8847a69?version=1.0.0) | 离线 ELF/PE 节表与编译加固（NX/PIE/Canary）分析 + 本机 IDA RPC 桥接（5 工具） |
| 7 | TDSQL 与 MySQL 受控读写与审计连接器 | `tdsql-mcp` | Connector (`agent-mcp`) | `v1.1.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/7cf6c08765614f77ba12334c59413934?version=1.1.0) | 腾讯云 TDSQL / TDSQL-C 通用受控读写（默认只读 + 参数化写/DDL 开关 + 敏感列脱敏，8 工具） |
| 8 | arXiv 与 Crossref 学术论文检索连接器 | `arxiv-scholar-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/8473151f52864150942a9a70189575c3?version=1.0.0) | arXiv Atom 与 Crossref DOI 免密论文检索、BibTeX 生成与离线语法校验（5 工具） |
| 9 | TLS 证书与 DNS 站点安全诊断连接器 | `tls-dns-inspector-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/ceca86efce2a4c45abf3df130f7bc22a?version=1.0.0) | 公网 TLS 证书过期/SAN/套件巡检、DNS 解析、HTTPS 安全头与 PEM 私钥泄露检测（4 工具） |
| 10 | 飞书企微钉钉统一告警推送连接器 | `webhook-notify-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/106ef8512a904d4b99161f0c277d2afa?version=1.0.0) | 飞书卡片/企微/钉钉 Webhook 统一推送、HMAC-SHA256 加签与官方域名白名单防护（4 工具） |
| 11 | Docker 容器巡检与配置安全审计连接器 | `docker-inspect-mcp` | Connector (`agent-mcp`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/aeb51c67df2d47cbb8e4d9d961d21336?version=1.0.0) | 本机 Docker Engine API 巡检（敏感环境变量脱敏）+ 离线 Dockerfile/Compose 审计（5 工具） |
| 12 | 漏洞修复推演集群技能 | `vuln-repair-rehearsal-swarm` | SwarmSkill | `v1.0.0` | Agentic Hub 已提交 | 漏洞复现 → 最小补丁 → 回归门禁自动裁决（`rehearsal_gate.py`） |
| 13 | 白盒安全审计专家 | `whitebox-security-auditor` | Expert (`agent_template`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/7f00825ad16a4142972c6c543a2e9504?version=1.0.0) | 基于 Python AST 的危险 Sink 预扫描与 Finding 契约校验 |
| 14 | 漏洞审计与修复推演专家团 | `autovulmine-audit-fix-team` | Expert Team (`agent_group`) | `v1.0.0` | [Hub 页面](https://agentichub.openjiuwen.com/assets/9da1597a839d4690a4445db5bb9fa632?version=1.0.0) | 审计专家 + 修复工程师 + 回归评审官三阶段交接校验器 |

---

## 本地一键验证（Python >= 3.10，零依赖）

```bash
python3 assets/sarif-semgrep-connector/sarif-semgrep-connector/scripts/mcp_server.py --self-test
python3 assets/chrome-cdp-mcp/chrome-cdp-mcp/scripts/chrome_cdp_mcp.py --self-test
python3 assets/overleaf-latex-mcp/overleaf-latex-mcp/scripts/overleaf_mcp.py --self-test
python3 assets/cve-osv-mcp/cve-osv-mcp/scripts/cve_osv_mcp.py --self-test
python3 assets/burpsuite-http-mcp/burpsuite-http-mcp/scripts/burpsuite_mcp.py --self-test
python3 assets/ida-binary-mcp/ida-binary-mcp/scripts/ida_binary_mcp.py --self-test
python3 assets/vuln-repair-rehearsal-swarm/scripts/rehearsal_gate.py --self-test
python3 assets/whitebox-security-auditor/whitebox-security-auditor/scripts/sink_prescan.py --self-test
python3 assets/autovulmine-audit-fix-team/autovulmine-audit-fix-team/scripts/team_handoff_runner.py --demo
```

## 安全边界声明

- 所有本机桥接类 MCP（Chrome CDP / Burp Suite / IDA Pro）默认强制仅允许 `127.0.0.1` / `localhost` / `::1` 回环地址，拒绝外网 SSRF。
- 所有文件读取类工具均内置 `realpath` 路径遍历防护。
- 不含任何硬编码密钥、Token 或第三方闭源依赖。

## 许可证

[MIT License](./LICENSE)
