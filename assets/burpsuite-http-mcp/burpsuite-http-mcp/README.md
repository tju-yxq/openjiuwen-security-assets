# Burp Suite 与 HTTP 报文审计连接器（`v1.0.0`）

## 指令依赖与版本说明

- **当前版本**：`v1.0.0`
- **指令依赖**：`python3`（`mcp.json` 启动配置：`python3 scripts/burpsuite_mcp.py`）
- **Python 版本要求**：`Python >= 3.10`（实测兼容 Python 3.11 / 3.12）
- **外部软件与第三方包依赖**：**无**。100% 纯 Python 标准库实现，启动与离线审计不依赖 Burp Suite、Java 或任何第三方库；在线桥接功能可选连接本机回环地址（默认 `http://127.0.0.1:9876`）。

## 自测与定位命令

```bash
python3 --version
python3 scripts/burpsuite_mcp.py --self-test
```
