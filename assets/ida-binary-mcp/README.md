# IDA Pro 桥接与二进制逆向分析连接器（`ida-binary-mcp`）

> **当前版本**：`v1.0.0` · **适配生态**：openJiuwen / JiuwenSwarm · **开源协议**：Apache-2.0
>
> **参考与致谢**：IDA 在线 JSON-RPC 桥接约定兼容开源项目 `mrexodia/ida-pro-mcp` 生态习惯，面向 openJiuwen 以**纯 Python 标准库**原创实现离线 PE/ELF 二进制解析器与回环桥接客户端。

本资产为 **openJiuwen 连接器（`agent-mcp` / `stdio-mcp`）**，采用「**离线纯标准库 PE/ELF 分析 + 在线本机回环 IDA Pro 桥接**」双模架构，即使未安装 IDA Pro 也能直接对 Windows PE 与 Linux ELF 二进制开展静态逆向预检。

## 运行环境、指令依赖与版本信息

| 项目 | 要求与说明 |
|---|---|
| **资产版本** | `v1.0.0` |
| **指令依赖** | `python3`（`mcp.json` 默认启动指令为 `python3 scripts/ida_binary_mcp.py`，请确保 `python3` 已加入系统 `PATH`） |
| **Python 版本** | `Python >= 3.10`（已在 Python 3.11 / 3.12 环境下验证通过） |
| **启动期外部软件依赖** | **无**（启动、离线 PE/ELF 解析、熵值分析、安全缓解检查与 `--self-test` 均不依赖 IDA Pro 或任何外部软件） |
| **第三方 Python 包依赖** | **无**（100% 仅使用 Python 标准库：`argparse`、`hashlib`、`json`、`math`、`os`、`pathlib`、`re`、`socket`、`struct`、`sys`、`urllib` 等） |
| **在线桥接（运行时可选）** | 如需连接本机运行中的 IDA Pro MCP 插件，可配置环境变量 `IDA_RPC_URL`（默认 `http://127.0.0.1:13337/mcp`，严格限制本机回环地址防 SSRF）。 |

## 提供的 5 个 MCP 工具

| 工具名称 | 功能说明 |
|---|---|
| `inspect_binary_headers` | 纯 Python 原生解析 PE（`.exe`/`.dll`）与 ELF（32/64 位）二进制文件头、架构、入口点、SHA-256、节区表与节区香农熵（自动标记高熵疑似加壳/加密节区）。 |
| `extract_binary_strings` | 提取二进制文件中的 ASCII 可读字符串，支持最小长度、关键词过滤与敏感 API/URL 线索识别。 |
| `check_binary_hardening` | 检查二进制编译安全缓解机制：PE（`ASLR` / `DEP/NX` / `HIGH_ENTROPY_VA` / `CFG`）与 ELF（`PIE` / `NX`）。 |
| `ida_rpc_call` | 通过本机回环地址向运行中的 IDA Pro MCP 插件发起通用 JSON-RPC 调用（如 `list_functions`、`get_xrefs_to`、`rename_function`）。 |
| `ida_decompile_function` | 通过本机回环 IDA Pro RPC 按函数名或地址直接请求反编译伪代码。 |

## 环境检查与快速自测

```bash
# 1. 检查 python3 指令与版本（需 >= 3.10）
python3 --version

# 2. 运行内置端到端自测（自动解析真实 PE/ELF 样本 + 回环模拟 IDA RPC，无需安装 IDA Pro）
python3 ida-binary-mcp/scripts/ida_binary_mcp.py --self-test
```
