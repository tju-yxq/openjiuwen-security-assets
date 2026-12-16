# Chrome 浏览器 CDP 调试与安全连接器（`chrome-cdp-mcp`）

> **当前版本**：`v1.0.0` · **适配生态**：openJiuwen / JiuwenSwarm · **开源协议**：Apache-2.0
>
> **参考与致谢**：工具命名与交互范式参考了 Google Chrome 官方开源项目 `ChromeDevTools/chrome-devtools-mcp`（Apache-2.0），面向 openJiuwen 生态以**纯 Python 标准库**原创重写并扩展了安全诊断能力。

本资产为 **openJiuwen 连接器（`agent-mcp` / `stdio-mcp`）**，通过内置的纯 Python RFC 6455 WebSocket + CDP 客户端直接对接本机回环 Chrome / Edge 调试端口（默认 `http://127.0.0.1:9222`），为 openJiuwen 智能体提供轻量级浏览器查看、操作、截图与安全检查能力。

## 运行环境、指令依赖与版本信息

| 项目 | 要求与说明 |
|---|---|
| **资产版本** | `v1.0.0` |
| **指令依赖** | `python3`（`mcp.json` 默认启动指令为 `python3 scripts/chrome_cdp_mcp.py`，请确保 `python3` 已加入系统 `PATH`） |
| **Python 版本** | `Python >= 3.10`（已在 Python 3.11 / 3.12 环境下验证通过） |
| **启动期外部软件依赖** | **无**（MCP Server 启动与内置 `--self-test` 均不依赖 Chrome、Node.js、Playwright、Puppeteer 等任何外部软件） |
| **第三方 Python 包依赖** | **无**（100% 仅使用 Python 标准库：`argparse`、`base64`、`hashlib`、`json`、`os`、`socket`、`struct`、`sys`、`urllib` 等） |
| **运行时可选配置** | 如需操作真实浏览器，请在本机启动开启远程调试端口的 Chrome/Edge（如 `--remote-debugging-port=9222`），可选环境变量 `CHROME_CDP_URL`（默认 `http://127.0.0.1:9222`，默认仅允许本机回环地址防 SSRF）。 |

## 提供的 9 个 MCP 工具

| 工具名称 | 功能说明 |
|---|---|
| `list_pages` | 列出当前 CDP 实例中所有打开的页面标签（`id`、`title`、`url`）。 |
| `new_page` | 新建标签页并可选打开指定 `http/https` URL。 |
| `close_page` | 关闭指定 `page_id` 对应的标签页。 |
| `navigate_page` | 将指定页面导航至目标 URL（CDP `Page.navigate`）。 |
| `take_snapshot` | 提取目标页面的结构化 DOM 快照（标题、URL、正文摘要、可交互按钮/链接/输入框清单）。 |
| `click_selector` | 按 CSS 选择器点击页面元素并返回状态反馈。 |
| `fill_selector` | 按 CSS 选择器向输入框填入文本并触发 `input`/`change` 事件。 |
| `take_screenshot` | 调用 CDP `Page.captureScreenshot` 截取当前页面 PNG（返回字节大小与 Base64 预览/数据）。 |
| `inspect_page_security` | 检查当前页面 Cookies 的 `httpOnly`/`secure`/`sameSite` 安全属性与页面表单/外链安全风险，便于与安全审计 Agent 联动。 |

## 环境检查与快速自测

```bash
# 1. 检查 python3 指令与版本（需 >= 3.10）
python3 --version

# 2. 运行内置端到端自测（内建回环模拟 CDP HTTP+WebSocket 服务端，无需安装 Chrome）
python3 chrome-cdp-mcp/scripts/chrome_cdp_mcp.py --self-test
```
