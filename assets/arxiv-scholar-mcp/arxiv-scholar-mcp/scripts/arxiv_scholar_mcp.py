#!/usr/bin/env python3
"""arxiv-scholar-mcp — Zero-dependency MCP stdio server for arXiv & Crossref/DOI paper search and BibTeX generation.

- 100% Python 3.10+ standard library (urllib, xml.etree.ElementTree, json, re).
- Connects to public, no-auth arXiv Atom API (export.arxiv.org) and Crossref REST API (api.crossref.org).
- Pairs naturally with overleaf-latex-mcp for end-to-end literature search -> BibTeX citation workflows.
"""

from __future__ import annotations

import argparse
import http.server
import json
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

SERVER_NAME = "arxiv-scholar-mcp"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

_USER_AGENT = "arxiv-scholar-mcp/1.0.0 (openJiuwen Agentic Hub; mailto:opensource@openjiuwen.dev)"
_ARXIV_API = "https://export.arxiv.org/api/query"
_CROSSREF_API = "https://api.crossref.org/works"
_ATOM_NS = {"atom": "http://www.w3.org/2005/Atom", "arxiv": "http://arxiv.org/schemas/atom"}
_ARXIV_ID_RE = re.compile(r"^(?:arXiv:)?(\d{4}\.\d{4,5}(?:v\d+)?|[a-z-]+(?:\.[A-Z]{2})?/\d{7}(?:v\d+)?)$", re.IGNORECASE)
_DOI_RE = re.compile(r"^10\.\d{4,9}/\S+$")
_MAX_RESP_BYTES = 2 * 1024 * 1024


def _http_get(url: str, timeout: float = 15.0) -> tuple[bytes | None, str | None]:
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(_MAX_RESP_BYTES + 1)
            if len(data) > _MAX_RESP_BYTES:
                return None, "响应体超过 2MB 上限"
            return data, None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:  # noqa: BLE001
        return None, f"网络请求失败：{exc}"


def _clean_ws(text: str | None) -> str:
    return re.sub(r"\s+", " ", (text or "")).strip()


def _make_cite_key(first_author: str, year: str, title: str) -> str:
    surname = re.sub(r"[^A-Za-z0-9]", "", (first_author.split()[-1] if first_author else "paper")).lower() or "paper"
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9]{3,}", title) if w.lower() not in {"the", "for", "with", "and", "from", "using", "via"}]
    kw = words[0] if words else "work"
    yr = re.sub(r"[^0-9]", "", year)[:4] or "nd"
    return f"{surname}{yr}{kw}"


def format_bibtex(entry: dict[str, Any]) -> str:
    authors = entry.get("authors") or []
    author_str = " and ".join(str(a) for a in authors) if authors else "Unknown"
    title = str(entry.get("title") or "Untitled").replace("{", "").replace("}", "")
    year = str(entry.get("year") or "")[:4] or "2026"
    cite_key = _make_cite_key(str(authors[0]) if authors else "paper", year, title)
    arxiv_id = str(entry.get("arxiv_id") or "").strip()
    doi = str(entry.get("doi") or "").strip()
    venue = str(entry.get("venue") or "").strip()
    url = str(entry.get("url") or "").strip()

    if venue and not arxiv_id:
        lines = [
            f"@article{{{cite_key},",
            f"  title     = {{{{{title}}}}},",
            f"  author    = {{{author_str}}},",
            f"  journal   = {{{venue}}},",
            f"  year      = {{{year}}},",
        ]
    else:
        lines = [
            f"@misc{{{cite_key},",
            f"  title     = {{{{{title}}}}},",
            f"  author    = {{{author_str}}},",
            f"  year      = {{{year}}},",
        ]
    if arxiv_id:
        lines.append(f"  eprint    = {{{arxiv_id}}},")
        lines.append("  archivePrefix = {arXiv},")
        primary_cat = str(entry.get("primary_category") or "").strip()
        if primary_cat:
            lines.append(f"  primaryClass = {{{primary_cat}}},")
    if doi:
        lines.append(f"  doi       = {{{doi}}},")
    if url:
        lines.append(f"  url       = {{{url}}},")
    if lines[-1].endswith(","):
        lines[-1] = lines[-1][:-1]
    lines.append("}")
    return "\n".join(lines)


def parse_arxiv_atom(xml_bytes: bytes) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_bytes)
    papers: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", _ATOM_NS):
        raw_id = _clean_ws(entry.findtext("atom:id", default="", namespaces=_ATOM_NS))
        arxiv_id = raw_id.rsplit("/abs/", 1)[-1] if "/abs/" in raw_id else raw_id
        title = _clean_ws(entry.findtext("atom:title", default="", namespaces=_ATOM_NS))
        summary = _clean_ws(entry.findtext("atom:summary", default="", namespaces=_ATOM_NS))
        published = _clean_ws(entry.findtext("atom:published", default="", namespaces=_ATOM_NS))
        updated = _clean_ws(entry.findtext("atom:updated", default="", namespaces=_ATOM_NS))
        authors = [
            _clean_ws(a.findtext("atom:name", default="", namespaces=_ATOM_NS))
            for a in entry.findall("atom:author", _ATOM_NS)
        ]
        authors = [a for a in authors if a]
        cats = [c.attrib.get("term", "") for c in entry.findall("atom:category", _ATOM_NS) if c.attrib.get("term")]
        primary_el = entry.find("arxiv:primary_category", _ATOM_NS)
        primary_cat = primary_el.attrib.get("term", "") if primary_el is not None else (cats[0] if cats else "")
        doi = _clean_ws(entry.findtext("arxiv:doi", default="", namespaces=_ATOM_NS))
        pdf_url = ""
        for link in entry.findall("atom:link", _ATOM_NS):
            if link.attrib.get("title") == "pdf" or link.attrib.get("type") == "application/pdf":
                pdf_url = link.attrib.get("href", "")
                break
        item = {
            "arxiv_id": arxiv_id,
            "title": title,
            "authors": authors,
            "year": published[:4],
            "published": published,
            "updated": updated,
            "primary_category": primary_cat,
            "categories": cats,
            "doi": doi or None,
            "url": f"https://arxiv.org/abs/{arxiv_id}" if arxiv_id else raw_id,
            "pdf_url": pdf_url or (f"https://arxiv.org/pdf/{arxiv_id}.pdf" if arxiv_id else ""),
            "abstract": summary[:800],
        }
        item["bibtex"] = format_bibtex(item)
        papers.append(item)
    return papers


def parse_crossref_work(msg: dict[str, Any]) -> dict[str, Any]:
    titles = msg.get("title") or []
    title = _clean_ws(titles[0] if isinstance(titles, list) and titles else str(titles or ""))
    authors: list[str] = []
    for a in msg.get("author") or []:
        if not isinstance(a, dict):
            continue
        given = str(a.get("given") or "").strip()
        family = str(a.get("family") or "").strip()
        full = f"{given} {family}".strip() or str(a.get("name") or "").strip()
        if full:
            authors.append(full)
    issued = (msg.get("issued") or {}).get("date-parts") or [[]]
    year = str(issued[0][0]) if issued and issued[0] else ""
    containers = msg.get("container-title") or []
    venue = _clean_ws(containers[0] if isinstance(containers, list) and containers else str(containers or ""))
    doi = str(msg.get("DOI") or "").strip()
    item = {
        "doi": doi,
        "title": title,
        "authors": authors,
        "year": year,
        "venue": venue,
        "type": str(msg.get("type") or ""),
        "cited_by_count": int(msg.get("is-referenced-by-count") or 0),
        "url": str(msg.get("URL") or (f"https://doi.org/{doi}" if doi else "")),
    }
    item["bibtex"] = format_bibtex(item)
    return item


def validate_bibtex_offline(bibtex_text: str) -> dict[str, Any]:
    if not isinstance(bibtex_text, str) or not bibtex_text.strip():
        return {"success": False, "error": "bibtex 文本不能为空"}
    entries = re.findall(r"@([a-zA-Z]+)\s*\{\s*([^,\s]+)\s*,", bibtex_text)
    if not entries:
        return {"success": False, "error": "未检测到合法的 BibTeX 条目（形如 @article{key, ...}）"}
    seen: set[str] = set()
    duplicates: list[str] = []
    issues: list[str] = []
    for etype, key in entries:
        if key in seen:
            duplicates.append(key)
        seen.add(key)
        if etype.lower() not in {"article", "inproceedings", "misc", "book", "phdthesis", "mastersthesis", "techreport", "incollection"}:
            issues.append(f"非常见条目类型 @{etype}（key={key}）")
    if bibtex_text.count("{") != bibtex_text.count("}"):
        issues.append(f"花括号数量不平衡：'{{'={bibtex_text.count('{')} vs '}}'={bibtex_text.count('}')}")
    if duplicates:
        issues.append(f"存在重复引用键：{', '.join(sorted(set(duplicates)))}")
    for req_field in ("title", "author", "year"):
        if not re.search(rf"\b{req_field}\s*=", bibtex_text, re.IGNORECASE):
            issues.append(f"缺少常见必填字段：{req_field}")
    return {
        "success": True,
        "entry_count": len(entries),
        "keys": [k for _, k in entries],
        "valid": len(issues) == 0,
        "issues": issues,
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "arxiv_search_papers",
        "description": "Search arXiv papers by keyword, author, or category (e.g. cs.CR, cs.AI, cs.SE) and return metadata + BibTeX.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords or arXiv query string"},
                "category": {"type": "string", "description": "Optional arXiv category filter (e.g. cs.CR, cs.CL)"},
                "max_results": {"type": "integer", "description": "Max results (1-25, default 5)"},
                "sort_by": {"type": "string", "enum": ["relevance", "lastUpdatedDate", "submittedDate"]},
            },
            "required": ["query"],
        },
    },
    {
        "name": "arxiv_get_paper",
        "description": "Fetch full metadata, abstract, PDF link, and ready-to-use BibTeX for a specific arXiv paper ID (e.g. 2401.00001).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "arxiv_id": {"type": "string", "description": "arXiv identifier (e.g. 2303.08774 or arXiv:2303.08774v2)"},
            },
            "required": ["arxiv_id"],
        },
    },
    {
        "name": "crossref_lookup_doi",
        "description": "Lookup publication metadata, venue, citation count, and BibTeX by DOI via public Crossref API.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "doi": {"type": "string", "description": "DOI string (e.g. 10.1145/3292500.3330701)"},
            },
            "required": ["doi"],
        },
    },
    {
        "name": "crossref_search_works",
        "description": "Search peer-reviewed journal/conference papers via Crossref REST API and return metadata + BibTeX.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Paper title, topic, or author keywords"},
                "rows": {"type": "integer", "description": "Max results (1-15, default 5)"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "bibtex_validate",
        "description": "Offline validator for BibTeX entries (checks brace balance, duplicate cite keys, and required fields).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bibtex": {"type": "string", "description": "BibTeX text to validate"},
            },
            "required": ["bibtex"],
        },
    },
]


def call_tool(
    name: str,
    arguments: dict[str, Any],
    arxiv_base: str = _ARXIV_API,
    crossref_base: str = _CROSSREF_API,
) -> dict[str, Any]:
    args = arguments if isinstance(arguments, dict) else {}

    if name == "bibtex_validate":
        return validate_bibtex_offline(str(args.get("bibtex") or ""))

    if name == "arxiv_search_papers":
        query = str(args.get("query") or "").strip()
        if not query:
            return {"success": False, "error": "query 不能为空"}
        cat = str(args.get("category") or "").strip()
        max_res = max(1, min(int(args.get("max_results") or 5), 25))
        sort_by = str(args.get("sort_by") or "relevance")
        if sort_by not in {"relevance", "lastUpdatedDate", "submittedDate"}:
            sort_by = "relevance"
        search_q = f"cat:{cat} AND all:{query}" if cat else f"all:{query}"
        url = f"{arxiv_base}?{urllib.parse.urlencode({'search_query': search_q, 'start': 0, 'max_results': max_res, 'sortBy': sort_by, 'sortOrder': 'descending'})}"
        data, err = _http_get(url)
        if err or data is None:
            return {"success": False, "error": err or "arXiv 查询失败"}
        try:
            papers = parse_arxiv_atom(data)
        except ET.ParseError as exc:
            return {"success": False, "error": f"arXiv XML 解析失败：{exc}"}
        return {"success": True, "query": search_q, "count": len(papers), "papers": papers}

    if name == "arxiv_get_paper":
        raw_id = str(args.get("arxiv_id") or "").strip()
        m = _ARXIV_ID_RE.match(raw_id)
        if not m:
            return {"success": False, "error": f"非法的 arXiv ID 格式：{raw_id!r}"}
        clean_id = m.group(1)
        url = f"{arxiv_base}?{urllib.parse.urlencode({'id_list': clean_id})}"
        data, err = _http_get(url)
        if err or data is None:
            return {"success": False, "error": err or "arXiv 查询失败"}
        try:
            papers = parse_arxiv_atom(data)
        except ET.ParseError as exc:
            return {"success": False, "error": f"arXiv XML 解析失败：{exc}"}
        if not papers:
            return {"success": False, "error": f"未找到 arXiv 论文：{clean_id}"}
        return {"success": True, "paper": papers[0]}

    if name == "crossref_lookup_doi":
        doi = str(args.get("doi") or "").strip()
        if not _DOI_RE.match(doi):
            return {"success": False, "error": f"非法的 DOI 格式：{doi!r}"}
        url = f"{crossref_base}/{urllib.parse.quote(doi, safe='')}"
        data, err = _http_get(url)
        if err or data is None:
            return {"success": False, "error": err or "Crossref DOI 查询失败"}
        try:
            obj = json.loads(data.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "error": f"Crossref JSON 解析失败：{exc}"}
        return {"success": True, "work": parse_crossref_work(obj.get("message") or {})}

    if name == "crossref_search_works":
        query = str(args.get("query") or "").strip()
        if not query:
            return {"success": False, "error": "query 不能为空"}
        rows = max(1, min(int(args.get("rows") or 5), 15))
        url = f"{crossref_base}?{urllib.parse.urlencode({'query': query, 'rows': rows})}"
        data, err = _http_get(url)
        if err or data is None:
            return {"success": False, "error": err or "Crossref 检索失败"}
        try:
            obj = json.loads(data.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "error": f"Crossref JSON 解析失败：{exc}"}
        items = (obj.get("message") or {}).get("items") or []
        works = [parse_crossref_work(it) for it in items if isinstance(it, dict)]
        return {"success": True, "query": query, "count": len(works), "works": works}

    return {"success": False, "error": f"未知工具：{name}"}


def _handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        res = call_tool(str(params.get("name") or ""), params.get("arguments") or {})
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                "isError": not bool(res.get("success", False)),
            },
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def _serve_stdio() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = _handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def _run_self_test() -> int:
    init_r = _handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_r and init_r["result"]["serverInfo"]["name"] == SERVER_NAME
    list_r = _handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_r and len(list_r["result"]["tools"]) == 5

    sample_atom = b"""<?xml version="1.0" encoding="UTF-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom" xmlns:arxiv="http://arxiv.org/schemas/atom">
      <entry>
        <id>http://arxiv.org/abs/2401.12345v1</id>
        <title>Automated Vulnerability Patching with Multi-Agent Swarms</title>
        <summary>We study deterministic patch verification.</summary>
        <published>2024-01-22T00:00:00Z</published>
        <updated>2024-01-23T00:00:00Z</updated>
        <author><name>Alice Zhang</name></author>
        <arxiv:primary_category term="cs.CR"/>
        <category term="cs.CR"/>
      </entry>
    </feed>"""

    sample_crossref = json.dumps({
        "message": {
            "DOI": "10.1145/1234567.1234568",
            "title": ["Secure Agent Sandboxing"],
            "author": [{"given": "Bob", "family": "Li"}],
            "issued": {"date-parts": [[2025]]},
            "container-title": ["CCS 2025"],
            "is-referenced-by-count": 42,
        }
    }).encode("utf-8")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.startswith("/arxiv"):
                self.send_response(200)
                self.send_header("Content-Type", "application/atom+xml")
                self.end_headers()
                self.wfile.write(sample_atom)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(sample_crossref)

        def log_message(self, fmt, *args):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        r1 = call_tool("arxiv_search_papers", {"query": "vulnerability"}, arxiv_base=f"http://127.0.0.1:{port}/arxiv")
        assert r1["success"] and r1["count"] == 1 and "2401.12345v1" in r1["papers"][0]["bibtex"]
        r2 = call_tool("crossref_lookup_doi", {"doi": "10.1145/1234567.1234568"}, crossref_base=f"http://127.0.0.1:{port}/works")
        assert r2["success"] and r2["work"]["cited_by_count"] == 42
        r3 = call_tool("bibtex_validate", {"bibtex": r1["papers"][0]["bibtex"]})
        assert r3["success"] and r3["valid"] is True
        bad_bib = call_tool("bibtex_validate", {"bibtex": "@article{k1, title={Unbalanced}"})
        assert bad_bib["success"] and bad_bib["valid"] is False
    finally:
        srv.shutdown()
        srv.server_close()

    print("SELF_TEST_PASSED: arxiv-scholar-mcp 5 tools + Atom/Crossref parsers + BibTeX validator verified.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="arXiv & Crossref academic MCP stdio server")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        return _run_self_test()
    _serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
