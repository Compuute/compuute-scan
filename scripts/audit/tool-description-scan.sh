#!/usr/bin/env bash
# ─────────────────────────────────────────────
# Tool-description scan for MCP audits (complements compuute-scan).
#
# compuute-scan reads code sinks; it has no rule for poisoned tool
# descriptions. This script extracts tool definitions statically from the
# target's source (the server is never started) and runs Cisco's
# mcp-scanner in offline `static` mode with its YARA analyzer: no API key,
# no network calls to Cisco.
#
# Usage: scripts/audit/tool-description-scan.sh <target-dir> [out-dir]
# Needs: node >= 18, npm, python3 (venv). Installs @babel/parser and
# cisco-ai-mcp-scanner into a temporary directory that is removed on exit.
# Pin versions below; bump deliberately.
# ─────────────────────────────────────────────
set -euo pipefail

BABEL_PARSER_VERSION="8.1.7"
CISCO_SCANNER_VERSION="${CISCO_SCANNER_VERSION:-4.8.8}"   # override via env

TARGET="${1:?usage: $0 <target-dir> [out-dir]}"
OUT="${2:-./tool-scan-out}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ -d "$TARGET" ] || { echo "error: $TARGET is not a directory" >&2; exit 2; }
mkdir -p "$OUT"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "[1/3] Installing helpers into $TMP"
npm install --silent --no-audit --no-fund --ignore-scripts --prefix "$TMP/node" \
  "@babel/parser@${BABEL_PARSER_VERSION}" >/dev/null
python3 -m venv "$TMP/venv"
"$TMP/venv/bin/pip" install --quiet "cisco-ai-mcp-scanner${CISCO_SCANNER_VERSION:+==$CISCO_SCANNER_VERSION}"

echo "[2/3] Extracting tool definitions (static, no execution)"
NODE_PATH="$TMP/node/node_modules" node "$HERE/extract-tools.js" "$TARGET" > "$TMP/tools-js.json"
python3 -I "$HERE/extract-tools.py" "$TARGET" > "$TMP/tools-py.json"
python3 -I - "$TMP/tools-js.json" "$TMP/tools-py.json" "$OUT/tools.json" <<'PY'
import json, sys
tools = []
for p in sys.argv[1:3]:
    tools += json.load(open(p))["tools"]
seen, uniq = set(), []
for t in tools:
    key = (t["name"], t["description"])
    if key not in seen:
        seen.add(key); uniq.append(t)
# mcp-scanner expects plain tools/list entries
clean = [{k: v for k, v in t.items() if not k.startswith("_")} for t in uniq]
json.dump({"tools": clean}, open(sys.argv[3], "w"), indent=2, ensure_ascii=False)
json.dump([{"name": t["name"], "source": t.get("_source")} for t in uniq],
          open(sys.argv[3].replace("tools.json", "tool-sources.json"), "w"), indent=2)
print(f"      {len(clean)} tool definitions")
PY

echo "[3/3] Running mcp-scanner static (YARA, offline)"
"$TMP/venv/bin/mcp-scanner" --analyzers yara --format by_severity \
  static --tools "$OUT/tools.json" | tee "$OUT/mcp-scanner.txt"

echo
echo "Wrote $OUT/tools.json, $OUT/tool-sources.json, $OUT/mcp-scanner.txt"
echo "Triage every hit manually: YARA matches wording, not intent."
