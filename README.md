# compuute-scan

**Open-source security scanner for MCP servers and the agentic payment surface. Covers every language with an official MCP SDK — TypeScript, JavaScript, Python, Go, Rust, C#, Java, Kotlin — plus x402 payment flows. Zero dependencies, fully offline, honest about its false-positive rate.**

[![Version](https://img.shields.io/badge/version-0.7.0-blue)](#)
[![License](https://img.shields.io/badge/license-MIT-green)](#license)
[![CI](https://github.com/Compuute/compuute-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/Compuute/compuute-scan/actions/workflows/ci.yml)

> **v0.7.0 — the x402 agentic-payment surface.** Ten rules plus a vulnerable-SDK version table for servers that take payment from autonomous agents: facilitator trust, replay, settlement ordering, spend caps. The x402 Foundation shipped fixes for three critical SDK flaws on 2026-08-18 without advisories, so `npm audit` and the PyPI index never flagged the vulnerable releases — version comparison is the only detection path, and this scanner carries the table. See [docs/x402-coverage.md](docs/x402-coverage.md).

---

## What It Does

`compuute-scan` analyzes MCP (Model Context Protocol) server source code for security vulnerabilities before deployment. It runs fully offline, requires no API keys, and covers **L0 Discovery**, **L1 Sandboxing**, **the x402 payment surface**, and **dependency-level risks**.

**Supports every language with an official MCP SDK:** TypeScript, JavaScript, Python, Go, Rust, C#, Java, and Kotlin. Aligned with the MCP 2025-11-25 specification and compatible with the official Microsoft C# SDK, the Java/Spring SDK, and the community TypeScript/Python/Go/Rust SDKs.

## Where This Fits

MCP scanning is no longer a scarce thing. Cisco ships `mcp-scanner` under Apache 2.0, Invariant Labs ships `mcp-scan`, Snyk ships `agent-scan`, and Akto sells a commercial module. If you want a free pattern detector for MCP servers, you have four good options and this is the fifth.

Three things here are not in the others:

| | compuute-scan |
|---|---|
| **Payment surface** | Ten rules for x402 agentic payments — facilitator trust, replay, settlement ordering, request-controlled quotes, spend caps — plus a vulnerable-SDK version table. No other MCP scanner covers this. |
| **Published false-positive rates** | Per-rule FP rates in [docs/FP-RATES.md](docs/FP-RATES.md) and a disclaimer in every output. None of the four publish independently verified detection rates. |
| **Named maintainer** | A security consultant who audits these systems for regulated clients, not a vendor funnel. Rules land within a week of the threat intel that motivates them. |

**What this tool is not.** It reads syntax, not data provenance. It produces a triage queue, not a verdict. Roughly 90% of raw findings do not survive manual review — that number is published rather than hidden, because a scanner that implies certainty is worse than one that admits what it is. Deciding whether a finding is real means reading the code, and that is a human job. If you need that done and signed for, see [compuute.se/audit](https://compuute.se/audit).

## Quick Start

```bash
npx compuute-scan ./path/to/mcp-server
```

Or with Docker isolation (recommended for client code):

```bash
git clone https://github.com/Compuute/compuute-scan.git
cd compuute-scan
docker compose build
./scan.sh clone https://github.com/org/mcp-server.git
./scan.sh run mcp-server --output audit-report.md
```

## Installation

```bash
# npm (global)
npm install -g compuute-scan

# npx (no install)
npx compuute-scan ./mcp-server

# Docker (isolated scanning)
git clone https://github.com/Compuute/compuute-scan.git
cd compuute-scan
docker compose build
```

**Requirements:** Node.js 18+. No `npm install` needed — zero external dependencies.

## What It Scans

### Security Layers

| Layer | Focus | Availability |
|-------|-------|-------------|
| **L0** | Discovery — transport detection, tool inventory, dependency pinning | Open Source |
| **L1** | Sandboxing — `eval()`, `exec.Command`, `pickle.loads`, path traversal, CORS, SSL bypass | Open Source |
| **L2** | Authorization — RBAC, secrets, JWT, PII/GDPR, crypto | [Compuute Professional Audit](https://compuute.se/audit) |
| **L3** | Tool Integrity — SSRF, SQL injection, prompt injection, supply chain | [Compuute Professional Audit](https://compuute.se/audit) |
| **L4** | Monitoring — audit logging, rate limiting, error leakage, ReDoS | [Compuute Professional Audit](https://compuute.se/audit) |

### Open Source Rules (L0 + L1)

**46 per-file rules + 3 negative rules + 3 dependency checks** covering code execution, sandboxing, discovery, supply chain, and the x402 agentic-payment surface:

| Category | Examples |
|----------|----------|
| **Code execution** | `eval()`, `exec.Command`, `pickle.loads`, `yaml.load`, `Runtime.exec`, `Process.Start` |
| **Deserialization** | `BinaryFormatter`, `ObjectInputStream`, `SoapFormatter` — banned .NET and Java sinks |
| **Path traversal** | Unsanitized file paths, missing `realpath()` checks |
| **CORS misconfiguration** | Wildcard origins across Express, Starlette, rs/cors, ASP.NET Core `AllowAnyOrigin`, Spring `@CrossOrigin` |
| **SSL/TLS bypass** | `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`, `danger_accept_invalid_certs` |
| **SQL injection** | Python f-string, Go `fmt.Sprintf`, Rust `format!()`, C# `SqlCommand`, Java JDBC string-concat |
| **Command injection** | Shell execution with untrusted input across all 8 languages |
| **Auth bypass** | C# `[AllowAnonymous]`, Spring `permitAll()` on sensitive endpoints |
| **Memory safety** | Rust `unsafe {}` blocks, missing `#[deny(unsafe_code)]` |
| **Insecure random** | `Math.random()`, `random.choices()`, `rand.Intn()` for security contexts |
| **Template injection** | Go `text/template` for HTML output |
| **Security headers** | Missing helmet/secure-headers middleware |
| **Known CVEs (offline)** | 40+ top npm/PyPI/Go packages with curated vulnerable version ranges, plus the x402 SDK releases that `npm audit` does not flag because their fixes shipped without advisories |
| **Dependency age** | Packages two or more major versions behind current |
| **License compliance** | Copyleft licenses (GPL, AGPL, LGPL, SSPL) in `node_modules` |
| **x402 payment surface** | Unpinned facilitator, testnet leakage into production quotes, amount precision, `X-Payment` decoding, unawaited settlement, payment replay, request-controlled payment requirements, payment-gate ordering, missing or disabled spend caps — mapped to the public record in [docs/x402-coverage.md](docs/x402-coverage.md) |
| **Discovery** | Transport detection, tool inventory, dependency pinning across 8 package managers |

### Language-Specific Rules

| Language | MCP SDK Status | Key Detections |
|---|---|---|
| **TypeScript/JS** | Official (Anthropic) | `eval`, `child_process`, CORS, npm hooks, unpinned git deps |
| **Python** | Official (Anthropic) | `pickle`, YAML unsafe load, f-string SQL, Starlette CORS, `verify=False` |
| **Go** | Official | `exec.Command`+sh, `fmt.Sprintf` SQL, `InsecureSkipVerify`, `text/template` XSS, `rs/cors` |
| **Rust** | Official | `unsafe {}`, `Command::new` + `format!`, SQL via `format!`, `danger_accept_invalid_certs` |
| **C#/.NET** | **Official (Microsoft, March 2026)** | `Process.Start`, `SqlCommand` concat, `[AllowAnonymous]`, `BinaryFormatter`, `AllowAnyOrigin` |
| **Java** | **Official (Spring/Java)** | `Runtime.exec`, JDBC concat, `ObjectInputStream`, Spring `permitAll`, `@CrossOrigin(*)` |
| **Kotlin** | Via Java SDK | Same as Java — JDBC, ObjectInputStream, Spring Security |

### Parsed Dependency Files

`package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `.csproj`, `pom.xml`, `build.gradle`, `build.gradle.kts`.

### Guard Detection

The scanner checks a **±15-line window** around each finding for mitigation patterns (`validatePath()`, `sanitize()`, `realpath()`, etc.). Mitigated findings remain in the report with severity downgraded by one level — nothing is hidden, but noise is reduced.

### Negative Checks

Detects the **absence** of security controls across the entire codebase: no input validation (zod/pydantic), no security headers (helmet). Architectural risks that pattern matching alone won't catch.

## Full Security Assessment

The open-source scanner covers foundational L0-L1 risks and dependency-level checks. Production MCP deployments — especially those subject to NIS2, DORA, or GDPR — need deeper analysis with cross-file taint tracking and compliance evidence:

| Layer | What You Get | Analysis |
|-------|-------------|----------|
| **L2 Authorization** | RBAC, secret management, JWT/OAuth, PII/GDPR compliance, weak crypto | Knowledge-graph driven |
| **L3 Tool Integrity** | SSRF, injection, prompt poisoning, PII in responses, supply chain | Taint tracking |
| **L4 Runtime Monitoring** | Audit logging, rate limiting, error leakage, ReDoS | Cross-file behavioral |

**OWASP Top 10 (10/10). NIS2 Art. 21 (7/7). GDPR (6/6). DORA (4/7).** The open-source tier identifies. The audit tier traces attack paths, produces filing-ready compliance evidence, and prioritizes based on reachability — not just presence.

> **[Book a Compuute Professional Audit](https://compuute.se/audit)** — full L0-L4 assessment with compliance mapping for OWASP, NIS2, GDPR, and DORA.

## Docker-Isolated Scanning

For client engagements, `scan.sh` provides a hardened workflow where scanned code never touches the host filesystem:

```
┌──────────────┐         ┌──────────────────────┐
│  clone       │         │  scan                │
│  (git only)  │────────▶│  --network none      │
│  bridge net  │  volume │  read-only fs        │
└──────────────┘         │  cap_drop ALL        │
                         │  no-new-privileges   │
                         │  512MB / 1 CPU       │
                         └──────────────────────┘
```

| Property | Clone Container | Scan Container |
|----------|----------------|----------------|
| Network | Bridge (git only) | **none** — zero network stack |
| Filesystem | Read-only + tmpfs | **Read-only** |
| Capabilities | NET_RAW only | **All dropped** |
| User | Non-root (`scanner`) | Non-root (`scanner`) |
| Resources | 0.5 CPU, 256MB | 1 CPU, 512MB |

```bash
./scan.sh clone https://github.com/org/mcp-server.git   # Clone to isolated volume
./scan.sh run mcp-server --output audit.md               # Scan — zero network
./scan.sh local ~/code --output local-audit.md           # Scan local dir (mounted :ro)
./scan.sh list                                            # List cloned repos
./scan.sh clean mcp-server                                # Remove client code
```

## Tool-Description Scan (audit workflow)

compuute-scan reads code sinks. It has no rule for poisoned tool descriptions (instructions hidden in a tool's `description` that steer the calling agent). For audits, `scripts/audit/tool-description-scan.sh` covers that gap without starting the target server:

1. Extracts tool definitions statically from JS/TS (`@babel/parser`) and Python (`ast`) source.
2. Runs Cisco's [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) in offline `static` mode with its YARA rules (no API key, no calls to Cisco).

```bash
scripts/audit/tool-description-scan.sh ./path/to/mcp-server ./tool-scan-out
```

Helpers are installed into a temporary directory and removed afterwards; the CLI itself stays dependency-free. Versions are pinned in the script.

Measured on 2026-12-13: a planted poisoned description was flagged (high: credential harvesting, prompt injection); 161 tool descriptions from modelcontextprotocol/servers, microsoft/azure-devops-mcp and cloudflare/mcp-server-cloudflare produced no hits. Extraction is best-effort: descriptions built at runtime are missed. Triage every hit manually.

## CLI Options

```
compuute-scan <path> [options]

  --output, -o <file>        Write report to file
  --json                     Output as JSON
  --sarif                    Output as SARIF (GitHub Code Scanning)
  --layer <L0-L1>            Filter by security layer
  --min-severity <level>     Filter: critical, high, medium, low
  --fail-on-severity <level> Exit code 1 if findings >= severity (for CI)
  --verbose                  Show files being scanned
  --help, -h                 Show help
```

### CI Integration

```yaml
# GitHub Actions example
- run: npx compuute-scan ./src --fail-on-severity high --sarif --output results.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

## Adding Rules

As of v0.5.0, the scanner is organized as modules under `src/` and concatenated into `compuute-scan.js` by `scripts/build.js`. Do not edit the top-level `compuute-scan.js` directly — it is generated output.

Rules live in `src/rules-l1.js` (and `src/rules-x402.js` for the payment surface) as objects:

```javascript
{
  id: 'L1-037',
  title: 'Description',
  layer: 'L1',
  severity: 'high',
  owasp: 'A03:2021 Injection',
  nis2: 'Art. 21(2)(e)',
  description: 'What the rule detects',
  recommendation: 'How to fix it',
  test: (line) => /pattern/.test(line),
  guards: [/mitigationPattern/],
}
```

Build and run tests:

```bash
npm run build      # regenerates compuute-scan.js from src/
npm test           # runs the 231-assertion suite
npm run verify     # runs the supply-chain integrity check
```

See [CHANGELOG.md](CHANGELOG.md) for release history and [ROADMAP.md](ROADMAP.md) for planned features.

## Testing

```bash
npm test
```

The test suite runs 231 assertions covering URL validation, scoring, credential redaction, rate limiting, inline-ignore handling, config loading, function-boundary detection, per-rule pattern matching for every rule, dependency CVE/age checks, and an end-to-end self-scan.

## License

MIT — see [LICENSE](LICENSE).

## Contact

**Compuute AB** — Agentic AI Security
daniel@compuute.se | [compuute.se](https://compuute.se)
