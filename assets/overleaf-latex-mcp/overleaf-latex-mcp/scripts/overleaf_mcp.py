#!/usr/bin/env python3
"""Pure-Python stdlib Overleaf & LaTeX project collaboration stdio MCP server.

Version: 1.0.0
Command dependency: python3 (Python >= 3.10, standard library only; zero external
software or third-party packages required).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "overleaf-latex-mcp", "version": "1.0.0"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "build", "out", "node_modules"}
SECTION_RE = re.compile(r"^\\(section|subsection|subsubsection)\*?\{([^}]+)\}")
CITE_RE = re.compile(r"\\cite[a-zA-Z]*\*?(?:\[[^\]]*\])*\{([^}]+)\}")
BIB_KEY_RE = re.compile(r"@\w+\s*\{\s*([^,\s]+)\s*,")
MAX_READ_BYTES = 2 * 1024 * 1024


def _projects_root(override: str | None = None) -> Path:
    raw = (override or os.environ.get("OVERLEAF_PROJECTS_DIR") or "").strip()
    if not raw or raw == "${OVERLEAF_PROJECTS_DIR}":
        return Path.cwd().resolve()
    return Path(raw).expanduser().resolve()


def _safe_child(root: Path, rel_path: str) -> Path:
    base = os.path.realpath(str(root))
    candidate = os.path.realpath(os.path.join(base, rel_path))
    if candidate != base and not candidate.startswith(base + os.sep):
        raise ValueError(f"path escapes project root: {rel_path!r}")
    return Path(candidate)


def _resolve_project(project_name: str, root_override: str | None = None) -> Path:
    root = _projects_root(root_override)
    if not project_name or project_name in {".", ""}:
        return root
    proj = _safe_child(root, project_name)
    if not proj.is_dir():
        raise ValueError(f"project directory not found: {project_name!r}")
    return proj


def parse_sections(text: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    headers: list[tuple[int, str, str]] = []
    for idx, line in enumerate(lines):
        m = SECTION_RE.match(line.strip())
        if m:
            headers.append((idx, m.group(1), m.group(2).strip()))

    sections: list[dict[str, Any]] = []
    for i, (start_idx, level, title) in enumerate(headers):
        end_idx = headers[i + 1][0] - 1 if i + 1 < len(headers) else len(lines) - 1
        sections.append({
            "index": i,
            "level": level,
            "title": title,
            "start_line": start_idx + 1,
            "end_line": end_idx + 1,
            "line_count": max(0, end_idx - start_idx + 1),
        })
    return sections


def _extract_bib_keys(project_dir: Path) -> set[str]:
    keys: set[str] = set()
    for bib in project_dir.rglob("*.bib"):
        if any(part in SKIP_DIRS for part in bib.parts):
            continue
        content = bib.read_text(encoding="utf-8", errors="ignore")
        for m in BIB_KEY_RE.finditer(content):
            keys.add(m.group(1).strip())
    return keys


TOOLS = [
    {
        "name": "list_projects",
        "description": "List Overleaf/LaTeX project directories under OVERLEAF_PROJECTS_DIR.",
        "inputSchema": {"type": "object", "properties": {"projects_dir": {"type": "string"}}},
    },
    {
        "name": "list_files",
        "description": "List .tex, .bib, .sty, .cls, and image files inside a project directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "default": "."},
                "extension": {"type": "string", "description": "Optional extension filter e.g. .tex"},
                "projects_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "read_file",
        "description": "Read a file inside a project with optional 1-based start_line/end_line and realpath boundary guard.",
        "inputSchema": {
            "type": "object",
            "required": ["file_path"],
            "properties": {
                "project": {"type": "string", "default": "."},
                "file_path": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
                "projects_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "get_sections",
        "description": "Parse \\section, \\subsection, and \\subsubsection outline with line ranges from a .tex file.",
        "inputSchema": {
            "type": "object",
            "required": ["file_path"],
            "properties": {
                "project": {"type": "string", "default": "."},
                "file_path": {"type": "string"},
                "projects_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "get_section_content",
        "description": "Extract the exact body of a named LaTeX section from a .tex file.",
        "inputSchema": {
            "type": "object",
            "required": ["file_path", "section_title"],
            "properties": {
                "project": {"type": "string", "default": "."},
                "file_path": {"type": "string"},
                "section_title": {"type": "string"},
                "projects_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "write_section",
        "description": "Replace the body of an existing named LaTeX section while preserving its heading and surrounding sections.",
        "inputSchema": {
            "type": "object",
            "required": ["file_path", "section_title", "new_body"],
            "properties": {
                "project": {"type": "string", "default": "."},
                "file_path": {"type": "string"},
                "section_title": {"type": "string"},
                "new_body": {"type": "string"},
                "projects_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "status_summary",
        "description": "Summarize sections, approximate word count, and check \\cite{} keys against project .bib entries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "default": "."},
                "main_file": {"type": "string", "default": "main.tex"},
                "projects_dir": {"type": "string"},
            },
        },
    },
]


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    root_override = args.get("projects_dir")

    if name == "list_projects":
        root = _projects_root(root_override)
        projects: list[dict[str, Any]] = []
        if root.is_dir():
            for child in sorted(root.iterdir()):
                if child.is_dir() and child.name not in SKIP_DIRS and not child.name.startswith("."):
                    tex_cnt = sum(1 for p in child.rglob("*.tex") if not any(s in SKIP_DIRS for s in p.parts))
                    if tex_cnt > 0:
                        projects.append({"name": child.name, "tex_files": tex_cnt})
            root_tex = sum(1 for p in root.glob("*.tex"))
            if root_tex > 0:
                projects.insert(0, {"name": ".", "tex_files": root_tex})
        return {"projects_dir": str(root), "count": len(projects), "projects": projects}

    proj_dir = _resolve_project(str(args.get("project") or "."), root_override)

    if name == "list_files":
        ext = str(args.get("extension") or "").strip().lower()
        files: list[str] = []
        for p in sorted(proj_dir.rglob("*")):
            if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
                continue
            if ext and p.suffix.lower() != ext:
                continue
            files.append(str(p.relative_to(proj_dir)).replace("\\", "/"))
            if len(files) >= 500:
                break
        return {"project": proj_dir.name, "count": len(files), "files": files}

    if name == "read_file":
        target = _safe_child(proj_dir, str(args["file_path"]))
        if not target.is_file():
            raise ValueError(f"file not found: {args['file_path']}")
        raw = target.read_bytes()
        if len(raw) > MAX_READ_BYTES:
            raise ValueError("file exceeds 2MB read limit")
        lines = raw.decode("utf-8", errors="replace").splitlines()
        s = max(1, int(args.get("start_line") or 1))
        e = min(len(lines), int(args.get("end_line") or len(lines)))
        return {
            "file_path": str(args["file_path"]),
            "total_lines": len(lines),
            "start_line": s,
            "end_line": e,
            "content": "\n".join(lines[s - 1 : e]),
        }

    if name == "get_sections":
        target = _safe_child(proj_dir, str(args["file_path"]))
        text = target.read_text(encoding="utf-8", errors="replace")
        secs = parse_sections(text)
        return {"file_path": str(args["file_path"]), "count": len(secs), "sections": secs}

    if name == "get_section_content":
        target = _safe_child(proj_dir, str(args["file_path"]))
        text = target.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        secs = parse_sections(text)
        wanted = str(args["section_title"]).strip().lower()
        match = next((s for s in secs if s["title"].lower() == wanted), None)
        if match is None:
            match = next((s for s in secs if wanted in s["title"].lower()), None)
        if match is None:
            raise ValueError(f"section not found: {args['section_title']!r}")
        body = "\n".join(lines[match["start_line"] - 1 : match["end_line"]])
        return {"section": match, "content": body}

    if name == "write_section":
        target = _safe_child(proj_dir, str(args["file_path"]))
        text = target.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        secs = parse_sections(text)
        wanted = str(args["section_title"]).strip().lower()
        match = next((s for s in secs if s["title"].lower() == wanted), None)
        if match is None:
            raise ValueError(f"exact section title not found: {args['section_title']!r}")
        heading_line = lines[match["start_line"] - 1]
        new_body_lines = str(args["new_body"]).splitlines()
        updated = lines[: match["start_line"] - 1] + [heading_line] + new_body_lines + lines[match["end_line"] :]
        target.write_text("\n".join(updated) + "\n", encoding="utf-8")
        return {
            "updated": True,
            "file_path": str(args["file_path"]),
            "section_title": match["title"],
            "new_line_count": len(new_body_lines) + 1,
        }

    if name == "status_summary":
        main_file = str(args.get("main_file") or "main.tex")
        target = _safe_child(proj_dir, main_file)
        text = target.read_text(encoding="utf-8", errors="replace")
        secs = parse_sections(text)
        cited: set[str] = set()
        for m in CITE_RE.finditer(text):
            for k in m.group(1).split(","):
                if k.strip():
                    cited.add(k.strip())
        bib_keys = _extract_bib_keys(proj_dir)
        plain = re.sub(r"\\[a-zA-Z]+\*?(?:\[[^\]]*\])?(?:\{[^}]*\})?", " ", text)
        words = len(re.findall(r"[A-Za-z0-9]+|[\u4e00-\u9fff]", plain))
        return {
            "main_file": main_file,
            "section_count": len(secs),
            "approx_words": words,
            "cited_keys_count": len(cited),
            "bib_keys_count": len(bib_keys),
            "missing_bib_keys": sorted(cited - bib_keys),
            "unused_bib_keys": sorted(bib_keys - cited),
        }

    raise ValueError(f"unknown tool: {name}")


def handle_jsonrpc(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            res = handle_tool_call(str(params.get("name") or ""), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_jsonrpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def run_self_test() -> int:
    init_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "overleaf-latex-mcp"
    list_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp and len(list_resp["result"]["tools"]) == 7

    with tempfile.TemporaryDirectory() as tmp:
        proj = Path(tmp) / "paper_demo"
        proj.mkdir()
        (proj / "main.tex").write_text(
            "\\documentclass{article}\n\\begin{document}\n"
            "\\section{Introduction}\nHello \\cite{smith2025,missing2026}.\n"
            "\\section{Method}\nOriginal method text.\n\\end{document}\n",
            encoding="utf-8",
        )
        (proj / "refs.bib").write_text("@article{smith2025,\n  title={Demo}\n}\n", encoding="utf-8")

        projs = handle_tool_call("list_projects", {"projects_dir": tmp})
        assert projs["count"] == 1 and projs["projects"][0]["name"] == "paper_demo"

        secs = handle_tool_call("get_sections", {"projects_dir": tmp, "project": "paper_demo", "file_path": "main.tex"})
        assert secs["count"] == 2

        wr = handle_tool_call("write_section", {
            "projects_dir": tmp, "project": "paper_demo", "file_path": "main.tex",
            "section_title": "Method", "new_body": "Updated method text.",
        })
        assert wr["updated"] is True

        rd = handle_tool_call("get_section_content", {
            "projects_dir": tmp, "project": "paper_demo", "file_path": "main.tex", "section_title": "Method",
        })
        assert "Updated method text." in rd["content"]

        st = handle_tool_call("status_summary", {"projects_dir": tmp, "project": "paper_demo", "main_file": "main.tex"})
        assert st["missing_bib_keys"] == ["missing2026"], st

        # Path traversal guard check
        blocked = False
        try:
            handle_tool_call("read_file", {"projects_dir": tmp, "project": "paper_demo", "file_path": "../../etc/passwd"})
        except ValueError:
            blocked = True
        assert blocked, "traversal must be blocked"

    print("SELF_TEST_PASSED: overleaf-latex-mcp 7 tools + traversal guard verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="openJiuwen Overleaf & LaTeX stdio MCP connector")
    parser.add_argument("--self-test", action="store_true", help="Run zero-dependency self-test")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
