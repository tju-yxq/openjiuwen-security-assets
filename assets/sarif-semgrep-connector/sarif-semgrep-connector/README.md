# SARIF 与 Semgrep 扫描导入连接器（`v1.0.1`）

## 指令依赖与版本说明

- **当前版本**：`v1.0.1`
- **指令依赖**：`python3`（`mcp.json` 启动配置：`python3 scripts/mcp_server.py`）
- **Python 版本要求**：`Python >= 3.10`（实测兼容 Python 3.11 / 3.12）
- **外部软件与第三方包依赖**：**无**。全部源码仅使用 Python 标准库，启动与运行均不依赖 Semgrep CLI、CodeQL 或任何外部软件/第三方库。

## 自测与定位命令

```bash
python3 --version
python3 scripts/mcp_server.py --self-test
python3 scripts/mcp_server.py --demo
```
