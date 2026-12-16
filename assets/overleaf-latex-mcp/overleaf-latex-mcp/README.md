# Overleaf 与 LaTeX 论文协作连接器（`v1.0.0`）

## 指令依赖与版本说明

- **当前版本**：`v1.0.0`
- **指令依赖**：`python3`（`mcp.json` 启动配置：`python3 scripts/overleaf_mcp.py`）
- **Python 版本要求**：`Python >= 3.10`（实测兼容 Python 3.11 / 3.12）
- **外部软件与第三方包依赖**：**无**。100% 纯 Python 标准库实现，启动与运行不依赖 TeX Live、Git、Node.js 或任何第三方库。

## 自测与定位命令

```bash
python3 --version
python3 scripts/overleaf_mcp.py --self-test
```
