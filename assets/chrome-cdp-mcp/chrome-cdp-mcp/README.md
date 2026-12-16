# Chrome 浏览器 CDP 调试与安全连接器（`v1.0.0`）

## 指令依赖与版本说明

- **当前版本**：`v1.0.0`
- **指令依赖**：`python3`（`mcp.json` 启动配置：`python3 scripts/chrome_cdp_mcp.py`）
- **Python 版本要求**：`Python >= 3.10`（实测兼容 Python 3.11 / 3.12）
- **外部软件与第三方包依赖**：**无**。MCP 服务端源码 100% 仅依赖 Python 标准库（内置 RFC 6455 WebSocket 与 CDP 客户端），启动与内置自测不依赖 Node.js、Playwright、Puppeteer 或 Chrome 安装。
- **连接真实浏览器（运行时可选）**：在本机以 `--remote-debugging-port=9222` 启动 Chrome/Edge 后即可直接对接（默认 `CHROME_CDP_URL=http://127.0.0.1:9222`）。

## 自测与定位命令

```bash
python3 --version
python3 scripts/chrome_cdp_mcp.py --self-test
```
