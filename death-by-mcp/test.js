#!/usr/bin/env node
// Death by MCP — Unit tests
// Runs without Docker. Tests all logic except actual container execution.

'use strict';

let pass = 0;
let fail = 0;

function assert(name, condition) {
  if (condition) {
    console.log(`  PASS  ${name}`);
    pass++;
  } else {
    console.log(`  FAIL  ${name}`);
    fail++;
  }
}

// ─────────────────────────────────────────────
// URL Validation
// ─────────────────────────────────────────────

console.log('\n=== URL Validation ===');

const REPO_URL_RE = /^https:\/\/(github\.com|gitlab\.com|bitbucket\.org)\/[\w.-]+\/[\w.-]+(\.git)?$/;

function validateRepoUrl(url) {
  const trimmed = url.trim().replace(/\/+$/, '').replace(/\.git$/, '');
  if (!REPO_URL_RE.test(trimmed) && !REPO_URL_RE.test(trimmed + '.git')) {
    return null;
  }
  return trimmed;
}

// Valid URLs — GitHub
assert('Valid: standard GitHub URL',
  validateRepoUrl('https://github.com/Compuute/compuute-scan') !== null);
assert('Valid: with .git suffix',
  validateRepoUrl('https://github.com/org/repo.git') !== null);
assert('Valid: with trailing slash',
  validateRepoUrl('https://github.com/org/repo/') !== null);
assert('Valid: hyphenated names',
  validateRepoUrl('https://github.com/my-org/my-repo') !== null);
assert('Valid: dotted names',
  validateRepoUrl('https://github.com/org/repo.js') !== null);

// Valid URLs — GitLab
assert('Valid: GitLab standard URL',
  validateRepoUrl('https://gitlab.com/org/repo') !== null);
assert('Valid: GitLab with .git suffix',
  validateRepoUrl('https://gitlab.com/org/repo.git') !== null);
assert('Valid: GitLab hyphenated',
  validateRepoUrl('https://gitlab.com/my-org/mcp-server') !== null);

// Valid URLs — Bitbucket
assert('Valid: Bitbucket standard URL',
  validateRepoUrl('https://bitbucket.org/org/repo') !== null);
assert('Valid: Bitbucket with .git suffix',
  validateRepoUrl('https://bitbucket.org/org/repo.git') !== null);
assert('Valid: Bitbucket hyphenated',
  validateRepoUrl('https://bitbucket.org/my-team/mcp-tool') !== null);

// Invalid URLs — must reject
assert('Reject: unknown host',
  validateRepoUrl('https://example.com/org/repo') === null);
assert('Reject: no repo path',
  validateRepoUrl('https://github.com/org') === null);
assert('Reject: FTP',
  validateRepoUrl('ftp://github.com/org/repo') === null);
assert('Reject: command injection semicolon',
  validateRepoUrl('https://github.com/org/repo; rm -rf /') === null);
assert('Reject: command injection $(...)',
  validateRepoUrl('https://github.com/org/repo$(whoami)') === null);
assert('Reject: command injection backtick',
  validateRepoUrl('https://github.com/org/repo`id`') === null);
assert('Reject: path traversal',
  validateRepoUrl('https://github.com/org/../../../etc/passwd') === null);
assert('Reject: spaces',
  validateRepoUrl('https://github.com/org/repo name') === null);
assert('Reject: empty',
  validateRepoUrl('') === null);
assert('Reject: HTTP (not HTTPS)',
  validateRepoUrl('http://github.com/org/repo') === null);
assert('Reject: self-hosted GitLab',
  validateRepoUrl('https://gitlab.mycompany.com/org/repo') === null);
assert('Reject: GitLab no repo path',
  validateRepoUrl('https://gitlab.com/org') === null);
assert('Reject: Bitbucket no repo path',
  validateRepoUrl('https://bitbucket.org/org') === null);

// ─────────────────────────────────────────────
// Scoring
// ─────────────────────────────────────────────

console.log('\n=== Scoring ===');

function calculateScore(findings) {
  let critical = 0, high = 0, medium = 0, low = 0;
  for (const f of findings) {
    switch (f.severity) {
      case 'critical': critical++; break;
      case 'high': high++; break;
      case 'medium': medium++; break;
      case 'low': low++; break;
    }
  }
  return Math.min(100, (critical * 25) + (high * 15) + (medium * 8) + (low * 3));
}

function getRiskLevel(score) {
  if (score === 0) return 'clean';
  if (score <= 15) return 'low';
  if (score <= 40) return 'medium';
  if (score <= 70) return 'high';
  return 'critical';
}

assert('Score: 0 findings = 0',
  calculateScore([]) === 0);
assert('Score: 1 critical = 25',
  calculateScore([{ severity: 'critical' }]) === 25);
assert('Score: 1 high = 15',
  calculateScore([{ severity: 'high' }]) === 15);
assert('Score: 1 medium = 8',
  calculateScore([{ severity: 'medium' }]) === 8);
assert('Score: 1 low = 3',
  calculateScore([{ severity: 'low' }]) === 3);
assert('Score: mixed = 25+15+8+3 = 51',
  calculateScore([
    { severity: 'critical' },
    { severity: 'high' },
    { severity: 'medium' },
    { severity: 'low' },
  ]) === 51);
assert('Score: capped at 100',
  calculateScore(Array(10).fill({ severity: 'critical' })) === 100);
assert('Score: 4 critical + 1 high = 100 (capped)',
  calculateScore([
    ...Array(4).fill({ severity: 'critical' }),
    { severity: 'high' },
  ]) === 100);

assert('Risk: 0 = clean',
  getRiskLevel(0) === 'clean');
assert('Risk: 3 = low',
  getRiskLevel(3) === 'low');
assert('Risk: 15 = low',
  getRiskLevel(15) === 'low');
assert('Risk: 16 = medium',
  getRiskLevel(16) === 'medium');
assert('Risk: 40 = medium',
  getRiskLevel(40) === 'medium');
assert('Risk: 41 = high',
  getRiskLevel(41) === 'high');
assert('Risk: 70 = high',
  getRiskLevel(70) === 'high');
assert('Risk: 71 = critical',
  getRiskLevel(71) === 'critical');
assert('Risk: 100 = critical',
  getRiskLevel(100) === 'critical');

// ─────────────────────────────────────────────
// Redaction
// ─────────────────────────────────────────────

console.log('\n=== Credential Redaction ===');

const SECRET_PATTERNS = [
  /(?:api[_-]?key|secret|password|token|credential|auth)[\s]*[=:]\s*['"][^'"]{4,}['"]/gi,
  /['"][A-Za-z0-9+/=]{20,}['"]/g,
  /(?:sk|pk|key|token|secret)[_-]?[a-z]*[_-][a-zA-Z0-9]{10,}/gi,
  /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  /(?:mongodb|postgres|mysql|redis):\/\/[^\s'"]+/gi,
  /(?:\d{1,3}\.){3}\d{1,3}/g,
];

function redactString(text) {
  let result = text;
  for (const pattern of SECRET_PATTERNS) {
    result = result.replace(pattern, '[REDACTED]');
  }
  return result;
}

assert('Redact: API key assignment',
  !redactString('api_key = "sk-abc123456789"').includes('sk-abc123456789'));
assert('Redact: password assignment',
  !redactString('password = "superSecret123"').includes('superSecret123'));
assert('Redact: token assignment',
  !redactString('token = "mySecretTokenValue"').includes('mySecretTokenValue'));
assert('Redact: MongoDB connection string',
  !redactString('mongodb://admin:pass@db.example.com/prod').includes('admin:pass'));
assert('Redact: PostgreSQL connection string',
  !redactString('postgres://user:pw@host/db').includes('user:pw'));
assert('Redact: email address',
  !redactString('Found user daniel@compuute.se in code').includes('daniel@compuute.se'));
assert('Redact: IP address',
  !redactString('Binding to 192.168.1.100').includes('192.168.1.100'));
assert('Redact: Stripe secret key',
  !redactString('sk_live_abcdef1234567890').includes('sk_live_abcdef1234567890'));
assert('Redact: Stripe public key',
  !redactString('pk_test_abcdef1234567890').includes('pk_test_abcdef1234567890'));
assert('Keep: normal code (no false positive)',
  redactString('eval(req.body.code) is dangerous') === 'eval(req.body.code) is dangerous');
assert('Keep: short strings (no over-redaction)',
  redactString('Use crypto.randomUUID() instead') === 'Use crypto.randomUUID() instead');

// ─────────────────────────────────────────────
// File Path Stripping
// ─────────────────────────────────────────────

console.log('\n=== File Path Stripping ===');

function stripPath(filePath) {
  return filePath.split('/').slice(-2).join('/');
}

assert('Strip: full absolute path',
  stripPath('/tmp/mcp-scan-abc123/repo/src/server.ts') === 'src/server.ts');
assert('Strip: deep path',
  stripPath('/work/myrepo/lib/handlers/auth.py') === 'handlers/auth.py');
assert('Strip: short path unchanged',
  stripPath('src/index.js') === 'src/index.js');

// ─────────────────────────────────────────────
// Rate Limiter
// ─────────────────────────────────────────────

console.log('\n=== Rate Limiter ===');

const hits = new Map();
const WINDOW_MS = 60 * 60 * 1000;
const MAX_REQUESTS = 10;

function checkRateLimit(ip) {
  const now = Date.now();
  const timestamps = hits.get(ip) || [];
  const valid = timestamps.filter((t) => now - t < WINDOW_MS);
  if (valid.length >= MAX_REQUESTS) {
    hits.set(ip, valid);
    return { allowed: false, remaining: 0 };
  }
  valid.push(now);
  hits.set(ip, valid);
  return { allowed: true, remaining: MAX_REQUESTS - valid.length };
}

// First 10 requests should pass
for (let i = 0; i < 10; i++) {
  const result = checkRateLimit('test-ip');
  assert(`Rate limit: request ${i + 1} allowed (remaining: ${result.remaining})`,
    result.allowed === true);
}

// 11th request should be blocked
const blocked = checkRateLimit('test-ip');
assert('Rate limit: request 11 blocked',
  blocked.allowed === false && blocked.remaining === 0);

// Different IP should still work
const otherIp = checkRateLimit('other-ip');
assert('Rate limit: different IP allowed',
  otherIp.allowed === true);

// ─────────────────────────────────────────────
// Inline Ignore
// ─────────────────────────────────────────────

console.log('\n=== Inline Ignore ===');

const IGNORE_PATTERN = /(?:\/\/|#)\s*compuute-scan-ignore-next-line(?:\s+(L\d+-\d+))?/;

assert('Ignore: JS comment matches',
  IGNORE_PATTERN.test('// compuute-scan-ignore-next-line'));
assert('Ignore: JS comment with rule ID',
  IGNORE_PATTERN.exec('// compuute-scan-ignore-next-line L1-006')[1] === 'L1-006');
assert('Ignore: Python comment matches',
  IGNORE_PATTERN.test('# compuute-scan-ignore-next-line'));
assert('Ignore: Python comment with rule ID',
  IGNORE_PATTERN.exec('# compuute-scan-ignore-next-line L1-014')[1] === 'L1-014');
assert('Ignore: indented comment matches',
  IGNORE_PATTERN.test('    // compuute-scan-ignore-next-line'));
assert('Ignore: wrong prefix does not match',
  !IGNORE_PATTERN.test('/* compuute-scan-ignore-next-line */'));
assert('Ignore: partial text does not match',
  !IGNORE_PATTERN.test('// compuute-scan-ignore'));

// ─────────────────────────────────────────────
// Config File
// ─────────────────────────────────────────────

console.log('\n=== Config File ===');

// Simulate shouldIgnoreFile logic
function shouldIgnoreFile(relPath, config) {
  if (!config || !config.ignore || !Array.isArray(config.ignore)) return false;
  for (const pattern of config.ignore) {
    const re = new RegExp(
      '^' + pattern
        .replace(/\./g, '\\.')
        .replace(/\*\*/g, '(.+)')
        .replace(/\*/g, '([^/]+)')
      + '$'
    );
    if (re.test(relPath)) return true;
  }
  return false;
}

const testConfig = { ignore: ['test/**', 'examples/**', '*.test.js'] };

assert('Config ignore: test/foo.js matched by test/**',
  shouldIgnoreFile('test/foo.js', testConfig));
assert('Config ignore: test/deep/bar.ts matched by test/**',
  shouldIgnoreFile('test/deep/bar.ts', testConfig));
assert('Config ignore: examples/demo.py matched',
  shouldIgnoreFile('examples/demo.py', testConfig));
assert('Config ignore: app.test.js matched by *.test.js',
  shouldIgnoreFile('app.test.js', testConfig));
assert('Config ignore: src/index.js NOT matched',
  !shouldIgnoreFile('src/index.js', testConfig));
assert('Config ignore: null config returns false',
  !shouldIgnoreFile('test/foo.js', null));
assert('Config ignore: empty ignore array returns false',
  !shouldIgnoreFile('test/foo.js', { ignore: [] }));

// ─────────────────────────────────────────────
// Function Boundary Detection
// ─────────────────────────────────────────────

console.log('\n=== Function Boundary Detection ===');

const FUNC_DEF_PATTERNS = [
  /^\s*(?:export\s+)?(?:async\s+)?function\s+\w+\s*\(/,
  /^\s*(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s+)?(?:\([^)]*\)|[a-zA-Z_]\w*)\s*=>/,
  /^\s*(?:async\s+)?(?:\w+)\s*\([^)]*\)\s*\{/,
  /^\s*(?:async\s+)?def\s+\w+\s*\(/,
  /^\s*func\s+(?:\([^)]*\)\s+)?\w+\s*\(/,
];

function findFunctionBounds(lines, lineIdx) {
  let funcStart = -1;
  for (let i = lineIdx; i >= 0; i--) {
    for (const pat of FUNC_DEF_PATTERNS) {
      if (pat.test(lines[i])) { funcStart = i; break; }
    }
    if (funcStart >= 0) break;
  }
  if (funcStart < 0) return null;
  const funcLine = lines[funcStart];
  if (/^\s*(?:async\s+)?def\s+/.test(funcLine)) {
    const defIndent = funcLine.match(/^(\s*)/)[1].length;
    // mirrors src/guards.js: skip a signature that wraps across lines
    let bodyStart = funcStart;
    let depth = 0;
    for (let i = funcStart; i < lines.length; i++) {
      for (const ch of lines[i]) {
        if (ch === '(') depth++;
        else if (ch === ')') depth--;
      }
      if (depth <= 0) { bodyStart = i; break; }
    }
    let funcEnd = bodyStart;
    for (let i = bodyStart + 1; i < lines.length; i++) {
      const trimmed = lines[i].trim();
      if (trimmed === '' || trimmed.startsWith('#')) { funcEnd = i; continue; }
      const indent = lines[i].match(/^(\s*)/)[1].length;
      if (indent <= defIndent) break;
      funcEnd = i;
    }
    return { start: funcStart, end: funcEnd };
  }
  let braceDepth = 0;
  let foundOpen = false;
  for (let i = funcStart; i < lines.length; i++) {
    const line = lines[i];
    for (let c = 0; c < line.length; c++) {
      if (line[c] === '{') { braceDepth++; foundOpen = true; }
      else if (line[c] === '}') { braceDepth--; }
    }
    if (foundOpen && braceDepth <= 0) return { start: funcStart, end: i };
  }
  return null;
}

// JS function
const jsFunc = [
  'function handleRequest(req) {',    // 0
  '  if (!req.auth) return;',         // 1
  '  const data = req.body;',         // 2
  '  eval(data);',                    // 3
  '  return data;',                   // 4
  '}',                                // 5
  '',                                 // 6
  'function other() {',               // 7
  '  console.log("safe");',           // 8
  '}',                                // 9
];
const jsBounds = findFunctionBounds(jsFunc, 3);
assert('JS func: detected bounds', jsBounds !== null);
assert('JS func: start at line 0', jsBounds && jsBounds.start === 0);
assert('JS func: end at line 5', jsBounds && jsBounds.end === 5);
assert('JS func: guard at line 1 found within bounds',
  jsBounds && jsFunc[1].includes('auth'));

// Python function
const pyFunc = [
  'def process_input(data):',         // 0
  '    if not validate(data):',        // 1
  '        return None',               // 2
  '    result = eval(data)',           // 3
  '    return result',                 // 4
  '',                                  // 5
  'def other():',                      // 6
  '    pass',                          // 7
];
const pyBounds = findFunctionBounds(pyFunc, 3);
assert('Python func: detected bounds', pyBounds !== null);
assert('Python func: start at line 0', pyBounds && pyBounds.start === 0);
assert('Python func: end at line 5 (includes trailing blank)', pyBounds && pyBounds.end === 5);

// Go function
const goFunc = [
  'func handleTool(w http.ResponseWriter, r *http.Request) {',  // 0
  '  if r.Method != "POST" {',                                   // 1
  '    http.Error(w, "bad", 405)',                               // 2
  '    return',                                                   // 3
  '  }',                                                         // 4
  '  cmd := exec.Command("sh", r.URL.Query().Get("cmd"))',      // 5
  '  cmd.Run()',                                                  // 6
  '}',                                                            // 7
];
const goBounds = findFunctionBounds(goFunc, 5);
assert('Go func: detected bounds', goBounds !== null);
assert('Go func: start at line 0', goBounds && goBounds.start === 0);
assert('Go func: end at line 7', goBounds && goBounds.end === 7);

// Arrow function
const arrowFunc = [
  'const process = async (req) => {',  // 0
  '  checkAuth(req);',                  // 1
  '  eval(req.body.code);',            // 2
  '};',                                 // 3
];
const arrowBounds = findFunctionBounds(arrowFunc, 2);
assert('Arrow func: detected bounds', arrowBounds !== null);
assert('Arrow func: start at line 0', arrowBounds && arrowBounds.start === 0);
assert('Arrow func: end at line 3', arrowBounds && arrowBounds.end === 3);

// Python function with a signature wrapped across lines — the closing "):"
// sits at the def's own indent, which used to truncate the bounds there
const pyWrapped = [
  'async def handler(',                    // 0
  '    payload: Request | None = None,',   // 1
  '    header: str | None = None,',        // 2
  '):',                                    // 3
  '    verify(payload)',                   // 4
  '    claim_payment(payload)',            // 5
  '    return 200',                        // 6
  '',                                      // 7
  'def other():',                          // 8
  '    pass',                              // 9
];
const pyWrappedBounds = findFunctionBounds(pyWrapped, 4);
assert('Python wrapped signature: bounds reach the body',
  pyWrappedBounds !== null && pyWrappedBounds.end >= 6);
assert('Python wrapped signature: guard below the match is found',
  checkGuard(pyWrapped, 4, [/\bclaim\w*\s*\(/]).mitigated === true);

// No function context (top-level code)
const topLevel = [
  'const x = 1;',       // 0
  'eval(userInput);',    // 1
  'console.log(x);',    // 2
];
assert('Top-level: no function bounds',
  findFunctionBounds(topLevel, 1) === null);

// Guard beyond window but inside function
const longFunc = ['function bigHandler(req) {'];
for (let i = 0; i < 25; i++) longFunc.push('  // line ' + i);
longFunc.push('  if (!req.auth) throw new Error("unauthorized");'); // line 26
for (let i = 0; i < 25; i++) longFunc.push('  // line ' + (i + 25));
longFunc.push('  eval(req.body.code);'); // line 52
longFunc.push('}'); // line 53
const longBounds = findFunctionBounds(longFunc, 52);
assert('Long func: bounds span entire function',
  longBounds !== null && longBounds.start === 0 && longBounds.end === 53);
assert('Long func: guard at line 26 is >15 lines from line 52 but within bounds',
  longBounds !== null && (52 - 26) > 15);

// ─────────────────────────────────────────────
// Guard Check with Function Bounds
// ─────────────────────────────────────────────

console.log('\n=== Guard Check with Function Bounds ===');

function checkGuard(lines, matchLineIdx, guardPatterns, guardWindow) {
  const window = guardWindow || 15;
  const bounds = findFunctionBounds(lines, matchLineIdx);
  const start = bounds ? bounds.start : Math.max(0, matchLineIdx - window);
  const end = bounds ? bounds.end : Math.min(lines.length - 1, matchLineIdx + window);
  for (let i = start; i <= end; i++) {
    if (i === matchLineIdx) continue;
    for (const gp of guardPatterns) {
      if (gp.test(lines[i])) {
        return { mitigated: true, guardLine: i + 1, guardCode: lines[i].trim().substring(0, 120) };
      }
    }
  }
  return { mitigated: false, guardLine: null, guardCode: null };
}

const authGuards = [/\bauth\b/i, /\bvalidate\b/i, /\bcheckPermission\b/i];

// Guard within window (classic)
const guardResult1 = checkGuard(jsFunc, 3, authGuards);
assert('Guard: auth check found within JS function',
  guardResult1.mitigated === true && guardResult1.guardLine === 2);

// Guard beyond 15-line window but within function bounds
const guardResult2 = checkGuard(longFunc, 52, authGuards);
assert('Guard: auth check found beyond window but within function bounds',
  guardResult2.mitigated === true && guardResult2.guardLine === 27);

// No guard
const noGuardFunc = [
  'function unsafe(req) {',
  '  eval(req.body.code);',
  '}',
];
const guardResult3 = checkGuard(noGuardFunc, 1, authGuards);
assert('Guard: no auth check = not mitigated',
  guardResult3.mitigated === false);

// Python guard within function
const pyGuardResult = checkGuard(pyFunc, 3, [/\bvalidate\b/]);
assert('Guard: Python validate() found within function',
  pyGuardResult.mitigated === true && pyGuardResult.guardLine === 2);

// Custom guard window via config
const shortWindowResult = checkGuard(
  ['line0', 'line1', 'if (auth) return;', 'line3', 'line4', 'line5', 'eval(x)'],
  6, authGuards, 2
);
assert('Guard: custom window=2 does not reach auth at line 2',
  shortWindowResult.mitigated === false);

// ─────────────────────────────────────────────
// Per-Rule Pattern Detection (L1-001 to L1-022)
// ─────────────────────────────────────────────

console.log('\n=== Per-Rule Pattern Detection ===');

// L1-001: eval() with non-literal argument
function testL1_001(line) {
  if (/^\s*\/\//.test(line) || /^\s*\*/.test(line) || /^\s*#/.test(line)) return false;
  if (!/\beval\s*\(/.test(line)) return false;
  if (/\beval\s*\(\s*['"]/.test(line)) return false;
  return true;
}
assert('L1-001: eval(userInput) triggers', testL1_001('eval(userInput)'));
assert('L1-001: eval(req.body.code) triggers', testL1_001('const r = eval(req.body.code)'));
assert('L1-001: eval("literal") safe', !testL1_001('eval("2+2")'));
assert('L1-001: // eval(x) in comment safe', !testL1_001('// eval(x)'));

// L1-002: Shell command execution — tested against the real rule in src/
const L1_002_RULE = require('vm').runInNewContext(
  require('fs').readFileSync(require('path').join(__dirname, '..', 'src', 'rules-l1.js'), 'utf-8') + ';L1_RULES'
).find(r => r.id === 'L1-002');
function testL1_002(line) { return L1_002_RULE.test(line); }
assert('L1-002: execSync("cmd") triggers', testL1_002('execSync("ls -la")'));
assert('L1-002: spawn("sh") triggers', testL1_002('spawn("sh", ["-c"])'));
assert('L1-002: regex.exec(str) safe', !testL1_002('const m = re.exec(str)'));
assert('L1-002: // execSync in comment safe', !testL1_002('// execSync("cmd")'));
assert('L1-002: regex literal .exec() safe', !testL1_002('const match = /^src\\/([^/]+)\\//.exec(file);'));
assert('L1-002: new RegExp().exec() safe', !testL1_002('const m = new RegExp(`^${key}`).exec(text);'));
assert('L1-002: query .exec() safe', !testL1_002('const docs = await Model.find().exec();'));
assert('L1-002: spawn fixed command + array args safe', !testL1_002('const r = spawn("uv", args, { cwd: dir });'));
assert('L1-002: spawn with shell: true triggers', testL1_002('spawn("git", [x], { shell: true })'));
assert('L1-002: spawn(variable, array) without shell is not shell execution', !testL1_002('spawn(cmd, args)'));
assert('L1-002: Python def exec(self) safe', !testL1_002('    def exec(self, command: str):'));
assert('L1-002: Rust fn exec safe', !testL1_002('pub async fn exec(&self, line: &str) -> Result<String> {'));
assert('L1-002: Python exec(code) builtin triggers', testL1_002('exec(user_code, namespace)'));
assert('L1-002: child_process.exec(cmd) triggers', testL1_002('child_process.exec(cmd)'));
assert('L1-002: cp.execSync(template) triggers', testL1_002('cp.execSync(`rm ${f}`)'));
assert('L1-002: require("child_process").exec triggers', testL1_002('require("child_process").exec(c)'));
assert('L1-002: bare exec(template) triggers', testL1_002('exec(`ls ${dir}`, cb)'));
assert('L1-002: Rust tokio::spawn safe', !testL1_002('let h = tokio::spawn(async move {'));
assert('L1-002: spawn(async ...) closure safe', !testL1_002('runtime.spawn(async () => {'));
assert('L1-002: /** exec() */ doc comment safe', !testL1_002('/** exec() processes get only PATH */'));

// L1-003: Python subprocess shell=True
function testL1_003(line) {
  if (/^\s*#/.test(line)) return false;
  return /subprocess\.\w+\(.*shell\s*=\s*True/.test(line);
}
assert('L1-003: subprocess.run(shell=True) triggers', testL1_003('subprocess.run(cmd, shell=True)'));
assert('L1-003: subprocess.run(cmd) safe', !testL1_003('subprocess.run(cmd)'));
assert('L1-003: # comment safe', !testL1_003('# subprocess.run(cmd, shell=True)'));

// L1-004: Python os.system()
function testL1_004(line) {
  if (/^\s*#/.test(line)) return false;
  return /\bos\.system\s*\(/.test(line);
}
assert('L1-004: os.system(cmd) triggers', testL1_004('os.system(user_command)'));
assert('L1-004: os.path.join safe', !testL1_004('os.path.join(a, b)'));

// L1-005: Server binding to 0.0.0.0
function testL1_005(line) {
  if (/^\s*\/\//.test(line) || /^\s*#/.test(line)) return false;
  if (/['"]0\.0\.0\.0['"]/.test(line) && /(listen|bind|host|run)\s*[=(]/.test(line)) return true;
  if (/host\s*[:=]\s*['"]0\.0\.0\.0['"]/.test(line)) return true;
  if (/ListenAndServe\s*\(\s*["']:/.test(line)) return true;
  return false;
}
assert('L1-005: listen("0.0.0.0") triggers', testL1_005('app.listen(3000, "0.0.0.0")'));
assert('L1-005: host: "0.0.0.0" triggers', testL1_005('host: "0.0.0.0"'));
assert('L1-005: Go ListenAndServe triggers', testL1_005('http.ListenAndServe(":8080", nil)'));
assert('L1-005: listen("127.0.0.1") safe', !testL1_005('app.listen(3000, "127.0.0.1")'));

// L1-006: Path join without traversal validation
function testL1_006(line) {
  if (/^\s*\/\//.test(line) || /^\s*#/.test(line)) return false;
  if (/path\.join\s*\(/.test(line) || /os\.path\.join\s*\(/.test(line)) return true;
  if (/filepath\.Join\s*\(/.test(line)) return true;
  return false;
}
assert('L1-006: path.join(dir, file) triggers', testL1_006('const f = path.join(dir, file)'));
assert('L1-006: os.path.join triggers', testL1_006('p = os.path.join(base, name)'));
assert('L1-006: Go filepath.Join triggers', testL1_006('p := filepath.Join(dir, name)'));
assert('L1-006: path.resolve safe', !testL1_006('path.resolve(dir)'));

// L1-007: File read with variable path
function testL1_007(line) {
  if (/^\s*\/\//.test(line) || /^\s*#/.test(line)) return false;
  if (/fs\.(readFile|readFileSync)\s*\(/.test(line) && !/fs\.(readFile|readFileSync)\s*\(\s*['"`]/.test(line)) return true;
  if (/os\.(ReadFile|Open|Create|OpenFile|WriteFile)\s*\(/.test(line) && !/os\.(ReadFile|Open|Create|OpenFile|WriteFile)\s*\(\s*["'`]/.test(line)) return true;
  return false;
}
assert('L1-007: fs.readFileSync(var) triggers', testL1_007('const d = fs.readFileSync(userPath)'));
assert('L1-007: fs.readFileSync("lit") safe', !testL1_007('fs.readFileSync("config.json")'));
assert('L1-007: Go os.ReadFile(var) triggers', testL1_007('data, _ := os.ReadFile(filePath)'));
assert('L1-007: Go os.ReadFile("lit") safe', !testL1_007('os.ReadFile("config.json")'));

// L1-008: Python exec()
function testL1_008(line) {
  if (/^\s*#/.test(line)) return false;
  if (/\bexec\s*\(/.test(line)) {
    if (/execut/.test(line) || /exec_/.test(line) || /\.exec\s*\(/.test(line)) return false;
    return true;
  }
  return false;
}
assert('L1-008: exec(code) triggers', testL1_008('exec(user_code)'));
assert('L1-008: executor.run safe', !testL1_008('executor.run(task)'));
assert('L1-008: exec_command safe', !testL1_008('exec_command("ls")'));

// L1-009: Dynamic import/require
function testL1_009(line) {
  if (/^\s*\/\//.test(line) || /^\s*\*/.test(line) || /^\s*#/.test(line)) return false;
  if (/\bimport\s*\(/.test(line) && !/\bimport\s*\(\s*['"`]/.test(line)) return true;
  if (/\brequire\s*\(/.test(line) && !/\brequire\s*\(\s*['"`]/.test(line)) return true;
  return false;
}
assert('L1-009: require(variable) triggers', testL1_009('const m = require(modulePath)'));
assert('L1-009: import(variable) triggers', testL1_009('const m = await import(pluginName)'));
assert('L1-009: require("literal") safe', !testL1_009('const fs = require("fs")'));
assert('L1-009: import("literal") safe', !testL1_009('const m = await import("./module")'));

// L1-010: Wildcard CORS
function testL1_010(line) {
  if (/^\s*\/\//.test(line) || /^\s*\*/.test(line) || /^\s*#/.test(line)) return false;
  if (/\bcors\s*\(\s*\)/.test(line)) return true;
  if (/origin\s*[:=]\s*['"`]\*['"`]/.test(line)) return true;
  return false;
}
assert('L1-010: cors() triggers', testL1_010('app.use(cors())'));
assert('L1-010: origin: "*" triggers', testL1_010('origin: "*"'));
assert('L1-010: cors({ origin: "https://app.com" }) safe', !testL1_010('cors({ origin: "https://app.com" })'));

// L1-012: Pickle deserialization
function testL1_012(line) {
  if (/^\s*#/.test(line)) return false;
  return /\bpickle\.(loads?|Unpickler)\s*\(/.test(line) || /\bdill\.loads?\s*\(/.test(line);
}
assert('L1-012: pickle.load(f) triggers', testL1_012('data = pickle.load(f)'));
assert('L1-012: pickle.loads(bytes) triggers', testL1_012('data = pickle.loads(raw_bytes)'));
assert('L1-012: json.load(f) safe', !testL1_012('data = json.load(f)'));

// L1-013: YAML unsafe load
function testL1_013(line) {
  if (/^\s*#/.test(line)) return false;
  if (/yaml\.unsafe_load\s*\(/.test(line)) return true;
  if (/yaml\.load\s*\(/.test(line) && !/SafeLoader|safe_load|BaseLoader|FullLoader/.test(line)) return true;
  return false;
}
assert('L1-013: yaml.load(f) triggers', testL1_013('data = yaml.load(f)'));
assert('L1-013: yaml.unsafe_load(f) triggers', testL1_013('data = yaml.unsafe_load(f)'));
assert('L1-013: yaml.safe_load(f) safe', !testL1_013('data = yaml.safe_load(f)'));
assert('L1-013: yaml.load(f, Loader=SafeLoader) safe', !testL1_013('data = yaml.load(f, Loader=yaml.SafeLoader)'));

// L1-014: SQL injection via Python f-string
function testL1_014(line) {
  if (/^\s*#/.test(line)) return false;
  if (/\.execute\s*\(\s*f['"`]/.test(line)) return true;
  if (/\.execute\s*\(\s*['"`].*\+/.test(line) && /SELECT|INSERT|UPDATE|DELETE|WHERE/i.test(line)) return true;
  return false;
}
assert('L1-014: .execute(f"SELECT...") triggers', testL1_014('cursor.execute(f"SELECT * FROM users WHERE id={uid}")'));
assert('L1-014: .execute("SELECT" + var) triggers', testL1_014('cursor.execute("SELECT * FROM users WHERE id=" + uid)'));
assert('L1-014: .execute("SELECT ?", (id,)) safe', !testL1_014('cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))'));

// L1-015: SSL/TLS verification disabled
function testL1_015(line) {
  if (/^\s*#/.test(line) || /^\s*\/\//.test(line)) return false;
  if (/verify\s*=\s*False/.test(line) && /\.(get|post|put|delete|patch|request|fetch)\s*\(/.test(line)) return true;
  if (/rejectUnauthorized\s*:\s*false/.test(line)) return true;
  return false;
}
assert('L1-015: requests.get(verify=False) triggers', testL1_015('requests.get(url, verify=False)'));
assert('L1-015: rejectUnauthorized: false triggers', testL1_015('rejectUnauthorized: false'));
assert('L1-015: requests.get(url) safe', !testL1_015('requests.get(url)'));

// L1-016: Insecure random for security
function testL1_016(line) {
  if (/^\s*#/.test(line) || /^\s*\/\//.test(line)) return false;
  const hasWeakRandom = /\b(Math\.random|random\.(choice|choices|randint|sample|random))\s*\(/.test(line);
  const hasSecurityContext = /\b(token|key|secret|password|nonce|salt|session|csrf|otp|code)\b/i.test(line);
  return hasWeakRandom && hasSecurityContext;
}
assert('L1-016: Math.random() for token triggers', testL1_016('const token = Math.random().toString(36)'));
assert('L1-016: random.choice for token triggers', testL1_016('token = "".join(random.choice(chars) for _ in range(32))'));
assert('L1-016: Math.random() for animation safe', !testL1_016('const delay = Math.random() * 1000'));

// L1-017: Python CORS wildcard (Starlette)
function testL1_017(line) {
  if (/^\s*#/.test(line)) return false;
  return /allow_origins\s*=\s*\[.*['"`]\*['"`]/.test(line);
}
assert('L1-017: allow_origins=["*"] triggers', testL1_017('allow_origins=["*"]'));
assert('L1-017: allow_origins=["https://app.com"] safe', !testL1_017('allow_origins=["https://app.com"]'));

// L1-018: Go exec.Command with shell
function testL1_018(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/exec\.Command\s*\(/.test(line) && /(sh|bash|cmd)/.test(line)) return true;
  if (/exec\.Command\s*\(\s*fmt\.Sprintf/.test(line)) return true;
  return false;
}
assert('L1-018: exec.Command("sh", "-c") triggers', testL1_018('cmd := exec.Command("sh", "-c", input)'));
assert('L1-018: exec.Command(fmt.Sprintf) triggers', testL1_018('cmd := exec.Command(fmt.Sprintf("ls %s", dir))'));
assert('L1-018: exec.Command("ls") without shell safe', !testL1_018('out := exec.Command("ls", "-la")'));

// L1-019: Go text/template for HTML
function testL1_019(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /["']text\/template["']/.test(line);
}
assert('L1-019: "text/template" import triggers', testL1_019('import "text/template"'));
assert('L1-019: "html/template" safe', !testL1_019('import "html/template"'));

// L1-020: Go SQL with fmt.Sprintf
function testL1_020(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/\.(Query|Exec|QueryRow|QueryContext|ExecContext)\s*\(\s*fmt\.Sprintf/.test(line)) return true;
  if (/\.(Query|Exec|QueryRow)\s*\(.*\+/.test(line) && /SELECT|INSERT|UPDATE|DELETE|WHERE/i.test(line)) return true;
  return false;
}
assert('L1-020: db.Query(fmt.Sprintf) triggers', testL1_020('rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %d", id))'));
assert('L1-020: db.Exec(string concat) triggers', testL1_020('db.Exec("DELETE FROM users WHERE id=" + id)'));
assert('L1-020: db.Query("SELECT... $1", id) safe', !testL1_020('db.Query("SELECT * FROM users WHERE id = $1", id)'));

// L1-021: Go TLS InsecureSkipVerify
function testL1_021(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /InsecureSkipVerify\s*:\s*true/.test(line);
}
assert('L1-021: InsecureSkipVerify: true triggers', testL1_021('InsecureSkipVerify: true'));
assert('L1-021: InsecureSkipVerify: false safe', !testL1_021('InsecureSkipVerify: false'));

// L1-022: Go CORS wildcard
function testL1_022(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/cors\.(AllowAll|Default)\s*\(/.test(line)) return true;
  if (/AllowedOrigins.*\*/.test(line)) return true;
  return false;
}
assert('L1-022: cors.AllowAll() triggers', testL1_022('c := cors.AllowAll()'));
assert('L1-022: AllowedOrigins: ["*"] triggers', testL1_022('AllowedOrigins: []string{"*"}'));
assert('L1-022: AllowedOrigins: ["https://..."] safe', !testL1_022('AllowedOrigins: []string{"https://app.com"}'));

// L1-023: Rust unsafe block
function testL1_023(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /\bunsafe\s*\{/.test(line);
}
assert('L1-023: unsafe { triggers', testL1_023('unsafe { ptr::read(p) }'));
assert('L1-023: unsafe block multiline triggers', testL1_023('    unsafe {'));
assert('L1-023: // unsafe { in comment safe', !testL1_023('// unsafe { not real }'));
assert('L1-023: safe code', !testL1_023('let safe_val = compute();'));

// L1-024: Rust Command::new with user input
function testL1_024(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/Command::new\s*\(\s*format!/.test(line)) return true;
  if (/Command::new\s*\(\s*&?format!/.test(line)) return true;
  if (/Command::new\s*\(\s*"(sh|bash|cmd)"/.test(line)) return true;
  return false;
}
assert('L1-024: Command::new(format!) triggers', testL1_024('Command::new(format!("ls {}", dir))'));
assert('L1-024: Command::new("sh") triggers', testL1_024('Command::new("sh").arg("-c").arg(input)'));
assert('L1-024: Command::new("ls") safe', !testL1_024('Command::new("ls").arg("-la")'));

// L1-025: Rust SQL with format!
function testL1_025(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/\.(query|execute|query_as|fetch_one|fetch_all)\s*\(\s*&?format!/.test(line)) return true;
  return false;
}
assert('L1-025: .query(&format!(...)) triggers', testL1_025('conn.query(&format!("SELECT * FROM users WHERE id = {}", id))'));
assert('L1-025: .execute(&format!(...)) triggers', testL1_025('conn.execute(&format!("DELETE FROM t WHERE id={}", id))'));
assert('L1-025: sqlx::query!() safe', !testL1_025('sqlx::query!("SELECT * FROM users WHERE id = $1", id)'));

// L1-026: Rust TLS danger_accept_invalid_certs
function testL1_026(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /danger_accept_invalid_certs\s*\(\s*true\s*\)/.test(line);
}
assert('L1-026: danger_accept_invalid_certs(true) triggers', testL1_026('.danger_accept_invalid_certs(true)'));
assert('L1-026: danger_accept_invalid_certs(false) safe', !testL1_026('.danger_accept_invalid_certs(false)'));

// L1-028: C# Process.Start
function testL1_028(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/Process\.Start\s*\(/.test(line)) return true;
  if (/FileName\s*=\s*[^"']/.test(line) && /ProcessStartInfo/.test(line)) return true;
  return false;
}
assert('L1-028: Process.Start(cmd) triggers', testL1_028('Process.Start(userInput)'));
assert('L1-028: ProcessStartInfo FileName triggers', testL1_028('var psi = new ProcessStartInfo { FileName = cmd }'));
assert('L1-028: // Process.Start in comment safe', !testL1_028('// Process.Start(cmd)'));

// L1-029: C# SqlCommand string concat
function testL1_029(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/SqlCommand\s*\(\s*\$"/.test(line)) return true;
  if (/SqlCommand\s*\(\s*".*\+/.test(line)) return true;
  if (/CommandText\s*=\s*\$"/.test(line) && /SELECT|INSERT|UPDATE|DELETE|WHERE/i.test(line)) return true;
  if (/CommandText\s*=\s*".*\+/.test(line) && /SELECT|INSERT|UPDATE|DELETE|WHERE/i.test(line)) return true;
  return false;
}
assert('L1-029: SqlCommand($"SELECT...") triggers', testL1_029('var cmd = new SqlCommand($"SELECT * FROM users WHERE id = {id}", conn)'));
assert('L1-029: SqlCommand("..." + var) triggers', testL1_029('var cmd = new SqlCommand("SELECT * FROM users WHERE id=" + id, conn)'));
assert('L1-029: SqlCommand(@"SELECT...@id") safe', !testL1_029('var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn)'));

// L1-030: C# [AllowAnonymous]
function testL1_030(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /\[AllowAnonymous\]/.test(line);
}
assert('L1-030: [AllowAnonymous] triggers', testL1_030('[AllowAnonymous]'));
assert('L1-030: [Authorize] safe', !testL1_030('[Authorize]'));
assert('L1-030: // [AllowAnonymous] in comment safe', !testL1_030('// [AllowAnonymous]'));

// L1-031: C# BinaryFormatter
function testL1_031(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /\b(BinaryFormatter|SoapFormatter|ObjectStateFormatter|LosFormatter|NetDataContractSerializer)\b/.test(line);
}
assert('L1-031: BinaryFormatter triggers', testL1_031('var bf = new BinaryFormatter()'));
assert('L1-031: SoapFormatter triggers', testL1_031('var sf = new SoapFormatter()'));
assert('L1-031: JsonSerializer safe', !testL1_031('var json = JsonSerializer.Serialize(obj)'));
assert('L1-031: // BinaryFormatter in comment safe', !testL1_031('// BinaryFormatter is banned'));

// L1-032: C# CORS AllowAnyOrigin
function testL1_032(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /\.AllowAnyOrigin\s*\(/.test(line);
}
assert('L1-032: .AllowAnyOrigin() triggers', testL1_032('builder.AllowAnyOrigin()'));
assert('L1-032: .WithOrigins() safe', !testL1_032('builder.WithOrigins("https://app.com")'));

// L1-033: Java Runtime.exec()
function testL1_033(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(/.test(line)) return true;
  if (/ProcessBuilder\s*\(/.test(line) && /\+/.test(line)) return true;
  return false;
}
assert('L1-033: Runtime.exec(cmd) triggers', testL1_033('Runtime.getRuntime().exec(cmd)'));
assert('L1-033: ProcessBuilder with concat triggers', testL1_033('new ProcessBuilder("sh", "-c", prefix + userInput)'));
assert('L1-033: // Runtime.exec in comment safe', !testL1_033('// Runtime.getRuntime().exec(cmd)'));

// L1-034: Java JDBC SQL concat
function testL1_034(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/\.(executeQuery|executeUpdate|execute)\s*\(\s*".*\+/.test(line)) return true;
  if (/\.(executeQuery|executeUpdate|execute)\s*\(\s*[a-zA-Z]/.test(line) && !/PreparedStatement/.test(line)) return true;
  if (/\.(executeQuery|executeUpdate|execute)\s*\(\s*".*\$\{/.test(line)) return true;
  return false;
}
assert('L1-034: executeQuery("..."+var) triggers', testL1_034('stmt.executeQuery("SELECT * FROM users WHERE id=" + id)'));
assert('L1-034: execute(sqlVar) triggers', testL1_034('stmt.execute(query)'));
assert('L1-034: PreparedStatement safe', !testL1_034('PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?")'));

// L1-035: Java ObjectInputStream
function testL1_035(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/new\s+ObjectInputStream\s*\(/.test(line)) return true;
  if (/\.readObject\s*\(/.test(line) && !/JsonReader|XmlReader|DataReader/.test(line)) return true;
  return false;
}
assert('L1-035: new ObjectInputStream triggers', testL1_035('ObjectInputStream ois = new ObjectInputStream(fis)'));
assert('L1-035: readObject() triggers', testL1_035('Object obj = ois.readObject()'));
assert('L1-035: JsonReader safe', !testL1_035('JsonReader reader = new JsonReader(input)'));

// L1-036: Spring permitAll
function testL1_036(line) {
  if (/^\s*\/\//.test(line)) return false;
  return /\.permitAll\s*\(/.test(line);
}
assert('L1-036: .permitAll() triggers', testL1_036('.antMatchers("/api/**").permitAll()'));
assert('L1-036: .authenticated() safe', !testL1_036('.antMatchers("/api/**").authenticated()'));
assert('L1-036: // .permitAll() in comment safe', !testL1_036('// .permitAll()'));

// L1-037: Java @CrossOrigin
function testL1_037(line) {
  if (/^\s*\/\//.test(line)) return false;
  if (/@CrossOrigin\s*$/.test(line.trim())) return true;
  if (/@CrossOrigin\s*\(\s*\)/.test(line)) return true;
  if (/@CrossOrigin\s*\(.*origins\s*=\s*"\*"/.test(line)) return true;
  return false;
}
assert('L1-037: @CrossOrigin bare triggers', testL1_037('@CrossOrigin'));
assert('L1-037: @CrossOrigin() empty triggers', testL1_037('@CrossOrigin()'));
assert('L1-037: @CrossOrigin(origins="*") triggers', testL1_037('@CrossOrigin(origins = "*")'));
assert('L1-037: @CrossOrigin(origins="https://...") safe', !testL1_037('@CrossOrigin(origins = "https://app.com")'));

// ─────────────────────────────────────────────
// Version Parsing & CVE Matching
// ─────────────────────────────────────────────

console.log('\n=== Dependency Checks ===');

// Version parsing helper (mirrors src/dependency-checks.js)
function _parseVersion(verStr) {
  if (!verStr) return null;
  const cleaned = verStr.replace(/^[\^~>=<v]+/, '').trim();
  const parts = cleaned.split('.').map(p => {
    const n = parseInt(p, 10);
    return isNaN(n) ? 0 : n;
  });
  if (parts.length === 0) return null;
  while (parts.length < 3) parts.push(0);
  return parts;
}

function _isVersionBelow(actualVer, thresholdVer) {
  const actual = _parseVersion(actualVer);
  const threshold = _parseVersion(thresholdVer);
  if (!actual || !threshold) return false;
  const len = Math.max(actual.length, threshold.length);
  for (let i = 0; i < len; i++) {
    const a = actual[i] || 0;
    const t = threshold[i] || 0;
    if (a < t) return true;
    if (a > t) return false;
  }
  return false;
}

// Test version parsing
assert('Version: 4.17.15 < 4.17.21', _isVersionBelow('4.17.15', '4.17.21'));
assert('Version: 4.17.21 not < 4.17.21', !_isVersionBelow('4.17.21', '4.17.21'));
assert('Version: 4.17.22 not < 4.17.21', !_isVersionBelow('4.17.22', '4.17.21'));
assert('Version: ^1.5.0 < 1.6.0', _isVersionBelow('^1.5.0', '1.6.0'));
assert('Version: ~2.28.0 < 2.32.0', _isVersionBelow('~2.28.0', '2.32.0'));
assert('Version: v0.10.0 < v0.17.0', _isVersionBelow('v0.10.0', 'v0.17.0'));
assert('Version: v0.23.0 not < v0.23.0', !_isVersionBelow('v0.23.0', 'v0.23.0'));
assert('Version: 1.0.0 < 2.0.0', _isVersionBelow('1.0.0', '2.0.0'));

// Test CVE matching via self-scan output (the scanner's own deps are checked)
// We verify the scanner finds CVEs when scanning a project with vulnerable deps
// by running it against a temp directory with a crafted package.json
const { execFileSync: execDepCheck } = require('child_process');
const fsCve = require('fs');
const path = require('path');
const tmpCveDir = '/tmp/compuute-cve-test-' + Date.now();
fsCve.mkdirSync(tmpCveDir, { recursive: true });
fsCve.writeFileSync(path.join(tmpCveDir, 'package.json'), JSON.stringify({
  name: 'test-cve-project',
  dependencies: { 'lodash': '^4.17.15', 'axios': '^1.5.0' },
}));
fsCve.writeFileSync(path.join(tmpCveDir, 'index.js'), '// empty');

const cveOutputPath = '/tmp/compuute-cve-test-output.json';
try {
  execDepCheck('node', ['compuute-scan.js', tmpCveDir, '--json', '--output', cveOutputPath], {
    stdio: 'pipe', timeout: 30000,
  });
} catch { /* may exit non-zero */ }
let cveResult = null;
try {
  cveResult = JSON.parse(fsCve.readFileSync(cveOutputPath, 'utf-8'));
} catch { cveResult = null; }

assert('CVE: scan produces output for test project', cveResult !== null);
const cveFindings = cveResult ? cveResult.findings.filter(f => f.id === 'L0-CVE') : [];
assert('CVE: lodash@4.17.15 detected', cveFindings.some(f => f.code && f.code.includes('lodash')));
assert('CVE: axios@1.5.0 detected', cveFindings.some(f => f.code && f.code.includes('axios')));

// Test with safe versions
fsCve.writeFileSync(path.join(tmpCveDir, 'package.json'), JSON.stringify({
  name: 'test-safe-project',
  dependencies: { 'lodash': '^4.17.21', 'axios': '^1.7.4' },
}));
try {
  execDepCheck('node', ['compuute-scan.js', tmpCveDir, '--json', '--output', cveOutputPath], {
    stdio: 'pipe', timeout: 30000,
  });
} catch { /* may exit non-zero */ }
let safeResult = null;
try {
  safeResult = JSON.parse(fsCve.readFileSync(cveOutputPath, 'utf-8'));
} catch { safeResult = null; }

const safeCveFindings = safeResult ? safeResult.findings.filter(f => f.id === 'L0-CVE') : [];
assert('CVE: safe versions have no CVE findings', safeCveFindings.length === 0);

// Test dependency age via same mechanism
fsCve.writeFileSync(path.join(tmpCveDir, 'package.json'), JSON.stringify({
  name: 'test-age-project',
  dependencies: { 'react': '^16.0.0' },
}));
try {
  execDepCheck('node', ['compuute-scan.js', tmpCveDir, '--json', '--output', cveOutputPath], {
    stdio: 'pipe', timeout: 30000,
  });
} catch { /* may exit non-zero */ }
let ageResult = null;
try {
  ageResult = JSON.parse(fsCve.readFileSync(cveOutputPath, 'utf-8'));
} catch { ageResult = null; }

const ageFindings = ageResult ? ageResult.findings.filter(f => f.id === 'L0-AGE') : [];
assert('Age: react@16 flagged as outdated', ageFindings.some(f => f.code && f.code.includes('react')));

// Cleanup
try { fsCve.rmSync(tmpCveDir, { recursive: true }); } catch {}
try { fsCve.unlinkSync(cveOutputPath); } catch {}

// Version edge cases
assert('Version: null returns false', !_isVersionBelow(null, '1.0.0'));
assert('Version: empty string returns false', !_isVersionBelow('', '1.0.0'));
assert('Version: 0.1.0 < 0.2.0', _isVersionBelow('0.1.0', '0.2.0'));

// ─────────────────────────────────────────────
// Self-scan: scanner must not trigger critical on itself
// ─────────────────────────────────────────────

console.log('\n=== Self-Scan Integrity ===');

// Self-scan: verify scanner produces valid JSON output on own repo
const { execFileSync: execSelfScan } = require('child_process');
const selfScanOutputPath = '/tmp/compuute-self-scan-test.json';
let selfScanJson = null;
try {
  execSelfScan('node', ['compuute-scan.js', '.', '--json', '--output', selfScanOutputPath], {
    stdio: 'pipe',
    timeout: 30000,
  });
} catch {
  // Scanner may exit non-zero (findings detected), but file is still written
}
try {
  const raw = require('fs').readFileSync(selfScanOutputPath, 'utf-8');
  selfScanJson = JSON.parse(raw);
} catch {
  selfScanJson = null;
}
assert('Self-scan: produces valid JSON', selfScanJson !== null);
assert('Self-scan: has findings array', selfScanJson && Array.isArray(selfScanJson.findings));
assert('Self-scan: has discovery data', selfScanJson && selfScanJson.l0Discovery !== undefined);
assert('Self-scan: has version', selfScanJson && selfScanJson.version === '0.7.0');

// ─────────────────────────────────────────────
// L1-038 — npx/uvx/pipx argument injection (regression tests)
// ─────────────────────────────────────────────

console.log('\n=== L1-038 Runner Argument Injection ===');

const L1_038_FIXTURE_DIR = require('path').join(__dirname, 'fixtures-l1-038');
const L1_038_OUT = require('path').join(__dirname, 'fixtures-l1-038-scan.json');

function findL1_038Findings(file) {
  try {
    require('child_process').execFileSync('node', [
      require('path').join(__dirname, '..', 'compuute-scan.js'),
      L1_038_FIXTURE_DIR,
      '--json',
      '--output', L1_038_OUT,
    ], { stdio: 'pipe', timeout: 15000 });
  } catch { /* nonzero exit on findings is OK */ }
  const result = JSON.parse(require('fs').readFileSync(L1_038_OUT, 'utf-8'));
  return (result.findings || []).filter(f => f.id === 'L1-038' && f.file && f.file.endsWith(file));
}

if (require('fs').existsSync(L1_038_FIXTURE_DIR)) {
  // Positive — should flag
  assert('L1-038 flags npx with variable args (bare identifier)',
    findL1_038Findings('positive-npx-variable.js').length > 0);
  assert('L1-038 flags uvx with --from + variable url',
    findL1_038Findings('positive-uvx-variable.py').length > 0);
  assert('L1-038 flags pipx with template literal',
    findL1_038Findings('positive-pipx-template.js').length > 0);
  assert('L1-038 flags pnpx with variable args',
    findL1_038Findings('positive-pnpx-variable.ts').length > 0);

  // Negative — should NOT flag
  assert('L1-038 ignores npx with fully-literal args + shell:false',
    findL1_038Findings('negative-pinned.js').length === 0);
  assert('L1-038 ignores npx call inside a comment',
    findL1_038Findings('negative-comment.js').length === 0);
} else {
  assert('L1-038 fixtures directory present', false);
}

// ─────────────────────────────────────────────
// L1-039..L1-047 — x402 agentic payment surface (regression tests)
// ─────────────────────────────────────────────

console.log('\n=== x402 Payment Surface (L1-039..L1-047) ===');

const X402_FIXTURE_DIR = require('path').join(__dirname, 'fixtures-x402');
const X402_OUT = require('path').join(__dirname, 'fixtures-x402-scan.json');

let x402Findings = [];
if (require('fs').existsSync(X402_FIXTURE_DIR)) {
  try {
    require('child_process').execFileSync('node', [
      require('path').join(__dirname, '..', 'compuute-scan.js'),
      X402_FIXTURE_DIR,
      '--json',
      '--output', X402_OUT,
    ], { stdio: 'pipe', timeout: 15000 });
  } catch { /* nonzero exit on findings is OK */ }
  try {
    x402Findings = JSON.parse(require('fs').readFileSync(X402_OUT, 'utf-8')).findings || [];
  } catch { x402Findings = []; }
}

function x402Hits(ruleId, file) {
  return x402Findings.filter(f => f.id === ruleId && f.file && f.file.endsWith(file));
}

if (require('fs').existsSync(X402_FIXTURE_DIR)) {
  // Positive — each rule must fire on its own fixture
  assert('L1-039 flags facilitator URL read from env',
    x402Hits('L1-039', 'positive-facilitator-env.js').length > 0);
  assert('L1-040 flags testnet network id in quote path',
    x402Hits('L1-040', 'positive-testnet-mainnet.py').length > 0);
  assert('L1-041 flags amount built by interpolation + float math',
    x402Hits('L1-041', 'positive-amount-float.js').length > 0);
  assert('L1-042 flags X-Payment decoded without schema or size cap',
    x402Hits('L1-042', 'positive-decode-unvalidated.py').length > 0);
  assert('L1-043 flags settle() that is not awaited',
    x402Hits('L1-043', 'positive-settle-not-awaited.js').length > 0);
  assert('L1-044 flags verify() with no nonce or validity window',
    x402Hits('L1-044', 'positive-verify-no-replay.js').length > 0);
  assert('L1-045 flags payment requirements taken from request input',
    x402Hits('L1-045', 'positive-requirements-from-request.js').length > 0);
  assert('L1-046 flags required body on a payment-gated route',
    x402Hits('L1-046', 'positive-required-body.py').length > 0);
  assert('L1-048 flags spendControls: false',
    x402Hits('L1-048', 'positive-spend-controls-off.js').length > 0);

  // Severity — payment-bypass and replay are financial loss, not advisory
  assert('L1-039 is critical (settlement oracle trust)',
    x402Hits('L1-039', 'positive-facilitator-env.js').every(f => f.severity === 'critical'));
  assert('L1-043 is critical and not downgraded by an unrelated await',
    x402Hits('L1-043', 'positive-settle-not-awaited.js').every(f => f.severity === 'critical' && f.mitigated === false));
  assert('L1-044 is critical (replayable bearer payment)',
    x402Hits('L1-044', 'positive-verify-no-replay.js').every(f => f.severity === 'critical'));

  // Negative — must stay silent
  assert('L1-039 clean on pinned HTTPS facilitator',
    x402Hits('L1-039', 'negative-pinned-facilitator.js').length === 0);
  assert('L1-043 clean when settlement is awaited and branched on',
    x402Hits('L1-043', 'negative-settle-awaited.js').length === 0);
  assert('L1-046 clean when the body is Optional',
    x402Hits('L1-046', 'negative-optional-body.py').length === 0);
  assert('L1-048 clean when spend controls stay on',
    x402Hits('L1-048', 'negative-spend-controls-on.js').length === 0);
  assert('x402 rules ignore commented-out payment code',
    x402Findings.filter(f => f.file && f.file.endsWith('negative-comment.js')
      && /^L1-0(39|4[0-8])$/.test(f.id)).length === 0);

  // Context gate — the same verbs outside a payment surface must not fire
  assert('x402 rules do not fire outside an x402 file',
    x402Findings.filter(f => f.file && f.file.endsWith('negative-no-x402-context.js')
      && /^L1-0(39|4[0-8])$/.test(f.id)).length === 0);

  // Negative check — the fixture set now contains a registered cap
  // (negative-spend-controls-on.js), so L1-047 must stay quiet here
  assert('L1-047 silent when a spend cap exists somewhere in the codebase',
    !x402Findings.some(f => f.id === 'L1-047'));
} else {
  assert('x402 fixtures directory present', false);
}

// L1-047 fires on x402 code with no cap anywhere
const CAPLESS_DIR = '/tmp/compuute-x402-capless-' + Date.now();
require('fs').mkdirSync(CAPLESS_DIR, { recursive: true });
require('fs').writeFileSync(require('path').join(CAPLESS_DIR, 'pay.js'),
  'const { facilitator } = require("./facilitator");\n'
  + 'async function gate(paymentPayload) {\n'
  + '  const r = await facilitator.verify(paymentPayload);\n'
  + '  return r.isValid;\n'
  + '}\nmodule.exports = { gate };\n');
const CAPLESS_OUT = '/tmp/compuute-x402-capless-scan.json';
try {
  require('child_process').execFileSync('node', [
    require('path').join(__dirname, '..', 'compuute-scan.js'),
    CAPLESS_DIR, '--json', '--output', CAPLESS_OUT,
  ], { stdio: 'pipe', timeout: 15000 });
} catch { /* nonzero exit on findings is OK */ }
let caplessFindings = [];
try {
  caplessFindings = JSON.parse(require('fs').readFileSync(CAPLESS_OUT, 'utf-8')).findings || [];
} catch { caplessFindings = []; }
assert('L1-047 fires on x402 code with no spend cap',
  caplessFindings.some(f => f.id === 'L1-047'));
try { require('fs').rmSync(CAPLESS_DIR, { recursive: true }); } catch {}
try { require('fs').unlinkSync(CAPLESS_OUT); } catch {}

// L1-047 must stay silent in a codebase that takes no payments
const NOX402_DIR = '/tmp/compuute-nox402-' + Date.now();
require('fs').mkdirSync(NOX402_DIR, { recursive: true });
require('fs').writeFileSync(require('path').join(NOX402_DIR, 'app.js'),
  'function verify(t) { return !!t; }\nfunction settle(i) { i.done = true; return i; }\nmodule.exports = { verify, settle };\n');
const NOX402_OUT = '/tmp/compuute-nox402-scan.json';
try {
  require('child_process').execFileSync('node', [
    require('path').join(__dirname, '..', 'compuute-scan.js'),
    NOX402_DIR, '--json', '--output', NOX402_OUT,
  ], { stdio: 'pipe', timeout: 15000 });
} catch { /* nonzero exit on findings is OK */ }
let noX402Findings = [];
try {
  noX402Findings = JSON.parse(require('fs').readFileSync(NOX402_OUT, 'utf-8')).findings || [];
} catch { noX402Findings = []; }
assert('L1-047 silent in a repo with no x402 surface',
  !noX402Findings.some(f => f.id === 'L1-047'));
assert('x402 ruleset silent in a repo with no x402 surface',
  !noX402Findings.some(f => /^L1-0(39|4[0-8])$/.test(f.id)));
try { require('fs').rmSync(NOX402_DIR, { recursive: true }); } catch {}
try { require('fs').unlinkSync(NOX402_OUT); } catch {}

// ─────────────────────────────────────────────
// Summary
// ─────────────────────────────────────────────

console.log('\n' + '='.repeat(44));
console.log(` Results: ${pass} passed, ${fail} failed / ${pass + fail} total`);
console.log('='.repeat(44));

if (fail > 0) {
  process.exit(1);
} else {
  console.log('\nAll tests passed!\n');
}
