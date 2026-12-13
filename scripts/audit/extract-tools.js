#!/usr/bin/env node
// ─────────────────────────────────────────────
// Static extraction of MCP tool definitions from JS/TS source.
//
// Reads source files only: the target server is never started or imported.
// Output is MCP `tools/list`-shaped JSON for `mcp-scanner static --tools`.
//
// Audit-workflow helper, not part of the zero-dependency CLI. Needs
// @babel/parser, which scripts/audit/tool-description-scan.sh installs into a
// temporary directory.
//
// Usage: node extract-tools.js <dir> > tools.json
// ─────────────────────────────────────────────

'use strict';

const fs = require('fs');
const path = require('path');
const { parse } = require('@babel/parser');

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next']);
const EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.tsx', '.jsx']);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

function* walkFiles(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue; // never follow links out of the target
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walkFiles(full);
    } else if (entry.isFile() && EXTS.has(path.extname(entry.name))) {
      yield full;
    }
  }
}

// Best-effort static value of a literal node. Dynamic parts become "${…}".
function lit(node) {
  if (!node) return undefined;
  switch (node.type) {
    case 'StringLiteral':
    case 'NumericLiteral':
    case 'BooleanLiteral':
      return node.value;
    case 'TemplateLiteral':
      return node.quasis.map((q, i) => q.value.cooked + (node.expressions[i] ? '${…}' : '')).join('');
    case 'BinaryExpression':
      if (node.operator === '+') return `${lit(node.left) ?? '${…}'}${lit(node.right) ?? '${…}'}`;
      return undefined;
    case 'ObjectExpression': {
      const out = {};
      for (const p of node.properties) {
        if (p.type !== 'ObjectProperty') continue;
        const key = p.key.name ?? p.key.value;
        if (key !== undefined) out[key] = lit(p.value);
      }
      return out;
    }
    case 'ArrayExpression':
      return node.elements.map(lit);
    case 'TSAsExpression':
    case 'TSSatisfiesExpression':
      return lit(node.expression);
    default:
      return undefined;
  }
}

function keysOf(obj) {
  return obj.properties
    .filter((p) => p.type === 'ObjectProperty')
    .map((p) => p.key.name ?? p.key.value);
}

function visit(node, onNode) {
  if (!node || typeof node.type !== 'string') return;
  onNode(node);
  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key.endsWith('Comments')) continue;
    const child = node[key];
    if (Array.isArray(child)) child.forEach((c) => visit(c, onNode));
    else if (child && typeof child.type === 'string') visit(child, onNode);
  }
}

function extractFromSource(src, file) {
  const tools = [];
  let ast;
  try {
    ast = parse(src, {
      sourceType: 'unambiguous',
      allowReturnOutsideFunction: true,
      errorRecovery: true,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'importAttributes'],
    });
  } catch (err) {
    process.stderr.write(`[skip] ${file}: ${err.message}\n`);
    return tools;
  }
  visit(ast, (n) => {
    // Low-level server: { name, description, inputSchema } in a tools/list handler
    if (n.type === 'ObjectExpression') {
      const keys = keysOf(n);
      if (keys.includes('name') && keys.includes('description') &&
          (keys.includes('inputSchema') || keys.includes('input_schema'))) {
        const o = lit(n);
        const nameProp = n.properties.find((p) => p.type === 'ObjectProperty' && (p.key.name ?? p.key.value) === 'name');
        const name = typeof o.name === 'string' ? o.name : src.slice(nameProp.value.start, nameProp.value.end);
        if (typeof o.description === 'string') {
          tools.push({ name, description: typeof o.description === 'string' ? o.description : '', inputSchema: o.inputSchema || { type: 'object' }, _source: file });
        }
      }
    }
    // McpServer API: server.tool(name, description, ...) / server.registerTool(name, { description })
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' &&
        ['tool', 'registerTool'].includes(n.callee.property && n.callee.property.name)) {
      const [a0, a1] = n.arguments;
      if (!a0) return;
      // Names are often constants (TOOL_NAMES.x); keep the expression text as the name.
      const name = typeof lit(a0) === 'string' ? lit(a0) : src.slice(a0.start, a0.end);
      let desc = lit(a1);
      if (desc && typeof desc === 'object') desc = desc.description;
      if (typeof desc === 'string' && desc.length > 0) {
        tools.push({ name, description: typeof desc === 'string' ? desc : '', inputSchema: { type: 'object' }, _source: file });
      }
    }
  });
  return tools;
}

function main() {
  const target = process.argv[2];
  if (!target || !fs.existsSync(target)) {
    process.stderr.write('Usage: node extract-tools.js <dir>\n');
    process.exit(2);
  }
  const root = fs.realpathSync(target);
  const tools = [];
  const files = fs.statSync(root).isDirectory() ? walkFiles(root) : [root];
  for (const file of files) {
    if (fs.statSync(file).size > MAX_FILE_BYTES) continue;
    const rel = path.relative(root, file) || path.basename(file);
    tools.push(...extractFromSource(fs.readFileSync(file, 'utf8'), rel));
  }
  process.stdout.write(JSON.stringify({ tools }, null, 2) + '\n');
}

main();
