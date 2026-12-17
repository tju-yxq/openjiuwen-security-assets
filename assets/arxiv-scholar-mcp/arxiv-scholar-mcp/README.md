# arXiv 与 Crossref 学术论文检索连接器（`arxiv-scholar-mcp` `v1.0.0`）

| 项目 | 说明 |
| --- | --- |
| 资产版本 | `v1.0.0` |
| 依赖指令 | `python3`（`Python >= 3.10`） |
| 外部软件要求 | **无需预装任何外部软件或第三方 pip 包即可启动与运行**（100% 纯 Python 标准库） |

## 工具清单（5 个）

1. `arxiv_search_papers`：按关键词、分类（如 `cs.CR` / `cs.AI`）检索 arXiv 论文，返回摘要、PDF 链接与标准 BibTeX。
2. `arxiv_get_paper`：按 arXiv ID 精确获取论文元数据与 BibTeX。
3. `crossref_lookup_doi`：按 DOI 查询期刊/会议元数据、被引次数与 BibTeX。
4. `crossref_search_works`：在 Crossref 检索同行评审论文并生成 BibTeX。
5. `bibtex_validate`：纯离线校验 BibTeX 花括号平衡、重复引用键与必填字段。

## 本地自检

```bash
python3 scripts/arxiv_scholar_mcp.py --self-test
```
