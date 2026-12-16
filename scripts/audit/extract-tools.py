#!/usr/bin/env python3
"""Static extraction of MCP tool definitions from Python source.

Reads source files only: the target server is never imported or run.
Output is MCP tools/list-shaped JSON for `mcp-scanner static --tools`.

Covers three common shapes:
  - Tool(name=..., description=...) calls
  - {"name": ..., "description": ..., "inputSchema": ...} dict literals
  - @server.tool() / @mcp.tool() decorated functions (name + docstring)

Audit-workflow helper, standard library only. Run with `python3 -I`.
Usage: python3 -I extract-tools.py <dir> > tools.json
"""

import ast
import json
import os
import sys

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
MAX_FILE_BYTES = 2 * 1024 * 1024


def static_str(node):
    """Best-effort literal value; f-string holes become '{…}'."""
    try:
        return ast.literal_eval(node)
    except Exception:
        if isinstance(node, ast.JoinedStr):
            return "".join(v.value if isinstance(v, ast.Constant) else "{…}" for v in node.values)
        return None


def extract(tree, rel):
    tools = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            if "name" in kw and "description" in kw:
                name = static_str(kw["name"])
                if isinstance(name, str):
                    desc = static_str(kw["description"])
                    tools.append({"name": name, "description": desc if isinstance(desc, str) else "",
                                  "inputSchema": {"type": "object"}, "_source": rel})
        elif isinstance(node, ast.Dict):
            pairs = {static_str(k): v for k, v in zip(node.keys, node.values) if k is not None}
            if "name" in pairs and "description" in pairs and ("inputSchema" in pairs or "input_schema" in pairs):
                name = static_str(pairs["name"])
                if isinstance(name, str):
                    desc = static_str(pairs["description"])
                    schema = static_str(pairs.get("inputSchema") or pairs.get("input_schema"))
                    tools.append({"name": name, "description": desc if isinstance(desc, str) else "",
                                  "inputSchema": schema if isinstance(schema, dict) else {"type": "object"},
                                  "_source": rel})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                func = dec.func if isinstance(dec, ast.Call) else dec
                if isinstance(func, ast.Attribute) and func.attr == "tool":
                    tools.append({"name": node.name, "description": ast.get_docstring(node) or "",
                                  "inputSchema": {"type": "object"}, "_source": rel})
    return tools


def main():
    if len(sys.argv) != 2 or not os.path.exists(sys.argv[1]):
        sys.stderr.write("Usage: python3 -I extract-tools.py <dir>\n")
        sys.exit(2)
    root = os.path.realpath(sys.argv[1])
    paths = []
    if os.path.isfile(root):
        paths = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            paths += [os.path.join(dirpath, f) for f in filenames if f.endswith(".py")]
    tools = []
    for path in paths:
        if os.path.islink(path) or os.path.getsize(path) > MAX_FILE_BYTES:
            continue
        rel = os.path.relpath(path, root) if os.path.isdir(root) else os.path.basename(path)
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                tree = ast.parse(fh.read(), filename=rel)
        except SyntaxError as err:
            sys.stderr.write(f"[skip] {rel}: {err}\n")
            continue
        tools += extract(tree, rel)
    json.dump({"tools": tools}, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
