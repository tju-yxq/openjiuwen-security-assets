# Overleaf 与 LaTeX 论文协作连接器（`overleaf-latex-mcp`）

> **当前版本**：`v1.0.0` · **适配生态**：openJiuwen / JiuwenSwarm · **开源协议**：Apache-2.0

本资产为 **openJiuwen 连接器（`agent-mcp` / `stdio-mcp`）**，面向 Overleaf 本地 Git 同步项目与任意 LaTeX 论文工程，提供结构化的章节级读取、精准修改与参考文献引用检查能力，避免大模型整篇读写 `.tex` 浪费上下文。

## 运行环境、指令依赖与版本信息

| 项目 | 要求与说明 |
|---|---|
| **资产版本** | `v1.0.0` |
| **指令依赖** | `python3`（`mcp.json` 默认启动指令为 `python3 scripts/overleaf_mcp.py`，请确保 `python3` 已加入系统 `PATH`） |
| **Python 版本** | `Python >= 3.10`（已在 Python 3.11 / 3.12 环境下验证通过） |
| **外部软件依赖** | **无**（MCP Server 启动、运行与内置 `--self-test` 均不依赖 TeX Live、Git、Node.js 等任何外部软件） |
| **第三方 Python 包依赖** | **无**（100% 仅使用 Python 标准库：`argparse`、`json`、`os`、`pathlib`、`re`、`sys`、`tempfile` 等） |
| **环境变量配置** | 可选配置 `OVERLEAF_PROJECTS_DIR`（指向存放本地 Overleaf 同步项目的根目录；默认取当前工作目录）。所有文件读写均内置 `realpath` 路径穿越防护。 |

## 提供的 7 个 MCP 工具

| 工具名称 | 功能说明 |
|---|---|
| `list_projects` | 扫描 `OVERLEAF_PROJECTS_DIR` 下的所有 Overleaf / LaTeX 项目目录（含 `.tex` 数量统计）。 |
| `list_files` | 列出指定项目内的 `.tex` / `.bib` / `.sty` / `.cls` / 图片等文件相对路径。 |
| `read_file` | 读取项目内指定文本文件（支持按行范围截取，内置 `realpath` 越界拦截）。 |
| `get_sections` | 解析 `.tex` 文件中的 `\section` / `\subsection` / `\subsubsection` 章节大纲与起止行号。 |
| `get_section_content` | 按章节标题精准提取单个章节正文，大幅节省大模型 Token。 |
| `write_section` | 仅替换指定章节正文内容（可选自动备份），不影响论文其余章节。 |
| `status_summary` | 统计项目章节数、正文词数，并交叉比对 `\cite{...}` 与 `.bib` 条目，自动发现缺失引用或未使用文献。 |

## 环境检查与快速自测

```bash
# 1. 检查 python3 指令与版本（需 >= 3.10）
python3 --version

# 2. 运行内置端到端自测（自动在临时目录构造示例论文并验证全部 7 个工具，零外部依赖）
python3 overleaf-latex-mcp/scripts/overleaf_mcp.py --self-test
```
