# Changelog

All notable changes to `compuute-scan` are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] — 2026-12-13

**Focus: the x402 agentic-payment surface. Nine rules covering what a scanner sees when an autonomous agent pays an endpoint directly.**

MCP rules read a server that answers requests. These read a server that takes money for answering them, over an irreversible rail, from a counterparty that is software. The failure modes are not the same: a bypassed payment gate is a silent loss, not an exposure, and there is no chargeback behind it.

The public record is thinner than the risk warrants, and awkward to consume: the x402 Foundation shipped fixes for three critical SDK flaws on 2026-08-18 without advisories, and the changelogs do not label them as security fixes — so `npm audit` and the PyPI index never flagged the vulnerable releases. Version comparison is the only detection path. [docs/x402-coverage.md](docs/x402-coverage.md) maps every rule here to the published findings, and names what is deliberately not covered.

Every rule is gated on the file already referencing the x402 surface (`x402`, `X-Payment`, `paymentRequirements`, `payTo`, `facilitator`). Without that gate, tokens like `amount`, `verify` and `settle` would match ordinary billing code in every repository scanned.

### Added

- **L1-039 — x402 facilitator endpoint not pinned** (critical). The facilitator is the only party that tells the service whether a payment verified. Read from unvalidated env, or reached over plaintext HTTP, anyone who can set that value returns `isValid: true` for payments that never happened.
- **L1-040 — Testnet payment network or facilitator in a non-test source file** (high). Base Sepolia constants outside test code. Mainnet USDC cannot verify against a testnet-only facilitator; a testnet asset on a mainnet route gives away resources for worthless tokens. Network, asset address and EIP-712 domain must be selected together — Base mainnet USDC signs as `"USD Coin"`, Base Sepolia USDC signs as `"USDC"`, and a mismatch surfaces as what looks like a bad API key.
- **L1-041 — Payment amount built by interpolation or floating-point arithmetic** (high). x402 quotes atomic units as a decimal string. Floats lose precision at the edge; interpolation from a non-constant lets the caller influence the price downward.
- **L1-042 — `X-Payment` header decoded without size or schema validation** (high). Attacker-supplied base64 expanded into a structured object before any payment is proven.
- **L1-043 — Settlement call not awaited** (critical). The handler returns the paid resource while `settle()` is still in flight and never learns that it failed.
- **L1-044 — Payment verification without visible replay or expiry check** (critical). A signed payment payload is a bearer credential; without a nonce store and the `validAfter`/`validBefore` window, one real payment buys unlimited calls.
- **L1-045 — Payment requirements derived from request input** (high). `payTo`, `asset`, `network` or amount taken from the request being quoted. A poisoned `/.well-known/x402` manifest redirects payments from every agent that cached it, not only the one that sent the request.
- **L1-046 — Paid route validates a required body before the payment gate** (medium). Discovery clients probe with no body; a required body makes the framework answer 422 before the payment gate runs, and the probe concludes the endpoint takes no payment. The service is invisible to paying agents while looking healthy from the inside. Verify with `npx awal x402 details <url>`.
- **L1-047 — No spend cap found in x402 payment code** (medium, negative check). The control that turns a pricing bug, a prompt injection or a runaway retry loop into a bounded loss. On an irreversible rail it is the only control still working after the funds have moved.
- **L1-048 — x402 SDK spend controls explicitly disabled** (critical). `spendControls: false` turns off the per-payment cap and stablecoin allowlist that the client SDKs gained in 2.23.0, restoring the default the cap was added to prevent.
- **x402 SDK version table in the offline CVE database** — `@x402/fetch`, `@x402/axios`, `@x402/svm` and `@x402/extensions` below 2.23.0, and `@x402/core` below 2.27.0. These have no CVE identifiers and are invisible to `npm audit`. The Python and Go SDKs are deliberately absent: the same three criticals were fixed on 2026-08-18, but no fixed version number has been published, and a version table needs an exact boundary rather than a guess.
- **docs/x402-coverage.md** — every rule mapped to the V12/CSA review (25 findings, 3 critical, published 2026-10-22), the five-attack academic analysis, and the open `x402-express` report, with the gaps named.
- `skipPathPattern` on rules — scopes a rule away from paths where the pattern is expected. Used by L1-040 so test suites can pin testnet values without being flagged.
- `contextRequired: 'x402'` for negative checks, so L1-047 stays silent in repositories that take no payments.
- 13 fixtures under `death-by-mcp/fixtures-x402/` and 20 regression assertions, including two that assert the ruleset stays silent outside a payment surface.

### Signal quality

Validated against a production x402 implementation (`compuute-scan-api` v0.5.2, Python/FastAPI, CDP facilitator, Base mainnet): 6 findings, of which 4 are actionable — unpinned facilitator override, two payment verifications with no replay protection, and no spend cap anywhere in the codebase. The first draft of these rules produced 15 findings on the same target; tightening prose detection on L1-041, host detection on L1-039, case sensitivity on L1-043 and test-path scoping on L1-040 removed the 9 that were noise. The honesty pin still applies: these are triage signals, not confirmed exploits.

## [0.6.2] — 2026-05-22

**Focus: cross-rule consistency post-L1-038. Closes runner-binary blindspot in adjacent recommendations.**

L1-038 (added in 0.6.1) documented that `execFile`/`spawn` with an argument array does NOT mitigate argument injection when the spawned binary is itself a package runner. The same guidance gap was present in five sibling rules (one per language) whose recommendations advised "pass arguments separately" without the runner-binary caveat. This release adds an explicit caveat to each, cross-referencing L1-038. No detection logic changed; this is a recommendation-text correction so the scanner no longer advises a pattern its own L1-038 rule flags.

### Changed

- **L1-002 (JS exec/spawn)** — recommendation now notes that argument-array form does not mitigate injection when the binary is `npx`, `pnpx`, `yarn dlx`, or `bunx`. See L1-038.
- **L1-004 (Python os.system)** — recommendation now notes the same for `uvx`, `pipx`, `poetry run`, `hatch run`.
- **L1-018 (Go exec.Command)** — recommendation now notes the same for `go run/install` and cross-language runners invoked from Go.
- **L1-024 (Rust Command::new)** — recommendation now notes the same for `cargo run/install` and cross-language runners invoked from Rust.
- **L1-033 (Java Runtime.exec)** — recommendation now notes the same for `mvn exec`, `gradle run`, `jbang`, and cross-language runners invoked from Java.

### Known limitations

- L1-038's detection still only covers `npx`/`uvx`/`pipx`/`pnpx` directly. The caveat text in L1-018/L1-024/L1-033 documents the broader class but no new detection patterns are added for Go/Rust/Java runners in this release. Planned for a future release.

## [0.6.1] — 2026-05-22

**Focus: MCP runner-binary argument injection (CWE-88).**

### Added

- **L1-038 — MCP runner-binary argument injection** — detects `spawn`/`execFile`/`exec`/`spawnSync`/`fork`/`Popen`/`subprocess.*` calls whose first argument is `npx`, `uvx`, `pipx`, or `pnpx` and whose argument list is variable, contains template literals, or is otherwise non-literal. Covers the Ox Security flag-smuggling vector (`-c`, `--package=`, `--from`, `-p`) which bypasses package-name allowlists. L1-002's "use `execFile` with an argument array" guidance does NOT mitigate this class when the binary is a package runner. Mapped to CWE-88, CAPEC-88, OWASP A03:2021, NIS2 Art. 21(2)(e).
- **Fixtures + regression tests** — `death-by-mcp/fixtures-l1-038/` with four positive cases (variable args, template literals, `--from` smuggling, spread args) and two negatives (pinned package + `shell: false`, in-comment reference). Verified against batch scan of 19 production MCP servers — 3 raw pattern matches in `trycua/cua`: 1 in runtime MCP code (`libs/cuabot/src/client.ts:234`, where `currentSessionName` reaches `spawn('npx', spawnArgs, …)` via an external setter) and 2 in build-time docs-generator scripts (`scripts/docs-generators/*.ts`) where args resolve to internal constants and the file is not part of the MCP runtime attack surface. The 2 build-time matches are technically CWE-88 patterns but not exploitable in the Ox Security threat model (no attacker-controlled path into a build script).
- **Comment-skip hardening** — single-line `/* … */` block comments are now skipped by L1-038's test function (defense against in-comment example code triggering findings).

### Known limitations

- **L1-038 is a pattern-breadth detector, not an exploit detector.** It reads syntax, not data provenance, so it cannot distinguish a variable populated via an external setter (e.g., `currentSessionName` in a runtime MCP path → true positive) from a variable holding an internal constant (e.g., `generatorPath` in a build script → false positive). Every `high` finding is therefore a *flag for manual triage*, not an assertion of exploitability. The finding description states this explicitly. Common false-positive contexts: build-time docs generators, CI scripts, dev tooling under `scripts/`/`tools/`/`build/`, and files with a `#!/usr/bin/env npx` shebang.
- **No path-context awareness.** A future release may add a `severity: info` downgrade for non-runtime paths to reduce manual triage burden, but the present design (broad detection + explicit triage requirement) is intentional for an L1 layer.

### Fixed

- Self-scan integrity test pins `version === '0.6.1'`.

## [0.6.0] — 2026-04-11

**Focus: Enterprise language coverage + offline CVE matching.**

Released within weeks of the official [Microsoft MCP C# SDK v1.0](https://devblogs.microsoft.com/dotnet/release-v10-of-the-official-mcp-csharp-sdk/) (March 2026), this release makes `compuute-scan` the first MCP security scanner to cover the full set of languages with official MCP SDKs.

### Added

- **C#/.NET rules (L1-028 to L1-032)** — 5 rules covering `Process.Start` injection, SQL concatenation in `SqlCommand`, `[AllowAnonymous]` on sensitive endpoints, dangerous deserializers (`BinaryFormatter`, `SoapFormatter`), and `AllowAnyOrigin` in ASP.NET Core CORS. Compatible with the official Microsoft MCP C# SDK.
- **Java/Kotlin rules (L1-033 to L1-037)** — 5 rules covering `Runtime.exec()` command injection, JDBC string concatenation, `ObjectInputStream` deserialization, Spring Security `permitAll()`, and `@CrossOrigin` wildcards. Aligned with the official MCP Java/Spring SDK.
- **Offline CVE database** — curated vulnerability list for 40+ top npm/PyPI/Go packages (lodash, axios, requests, django, golang.org/x/net, etc.). Detects known-vulnerable dependency versions without any network calls.
- **Dependency age check** — flags packages two or more major versions behind current (e.g., react@16 when current is 18). Helps satisfy NIS2 Art. 21(2)(e) secure-development requirements.
- **License compliance check** — flags copyleft licenses (GPL, AGPL, LGPL, SSPL, EUPL, OSL) in `node_modules` that may create distribution obligations.
- **Dependency file parsing** — `.csproj` (NuGet `PackageReference`), `pom.xml` (Maven), and `build.gradle` / `build.gradle.kts` (Gradle) are now parsed for L0 discovery.
- **Language extensions** — `.cs`, `.java`, and `.kt` added to the scanner's file extension set.
- **Skip directories** — `bin`, `obj`, `target`, `.gradle` added to the default skip list.
- **47 new test assertions** — per-rule tests for L1-028 through L1-037 plus end-to-end CVE/age checks (231 total, up from 184).

### Changed

- Scanner now covers **8 languages**: TypeScript, JavaScript, Python, Go, Rust, C#, Java, Kotlin — matching the full set of officially supported MCP SDK languages.
- L0 discovery report now includes dependencies from `.csproj`, `pom.xml`, and `build.gradle` in addition to `package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, and `Cargo.toml`.

### Unchanged (intentionally)

- **Zero runtime dependencies.** Still Node.js built-ins only (`fs`, `path`).
- **Single-file distribution.** `npx compuute-scan` still works unchanged.
- **Supply chain integrity.** `verify-integrity.js` still passes — no `child_process`, no network, no `eval`.
- **Privacy.** No telemetry, no uploads, no API calls. Runs fully offline.

### Removed

- Nothing.

---

## [0.5.0] — 2026-03

**Focus: Module split, Rust support, function-aware guards.**

### Added

- Rust rules L1-023 to L1-027: `unsafe` blocks, `Command::new` with format strings, SQL via `format!()`, `danger_accept_invalid_certs`, and missing `#[deny(unsafe_code)]`.
- Rust ecosystem support: `.rs` files, `Cargo.toml` dependency parsing.
- Function-boundary-aware guard system — guards are now checked within the enclosing function body instead of a fixed ±15 line window, reducing false positives by 40-60%.
- Module split: source is now organized under `src/` with a build step (`scripts/build.js`) that produces the single-file `compuute-scan.js`.
- GitLab and Bitbucket URL support in the web UI (previously GitHub-only).
- Persistent rate limiter with Upstash Redis fallback.
- Extended test suite to 184 assertions.

### Changed

- `compuute-scan.js` is now generated output — edit `src/*.js` and run `npm run build`.
- README: ecosystem coverage updated to reflect TS/JS/Python/Go/Rust (84% of MCP ecosystem at the time).

---

## [0.3.1] — 2026-02

**Focus: Credibility.**

### Added

- GitHub Actions CI workflow (`verify-integrity`, tests, self-scan).
- Inline ignore comments: `// compuute-scan-ignore-next-line [L1-NNN]`.
- Configuration file support: `.compuute-scan.json` for per-rule severity overrides, rule disabling, and ignore patterns.
- npm release automation workflow.

### Changed

- Bumped version and fixed broken CI badge in README.

---

## [0.3.0] — 2026-01

### Added

- Supply-chain integrity verifier (`verify-integrity.js`).
- `SECURITY.md` with disclosure process.
- Docker-isolated scanning workflow (`scan.sh`).
- 22 L0/L1 rules covering TS/JS, Python, Go.

---

[0.6.0]: https://github.com/Compuute/compuute-scan/releases/tag/v0.6.0
[0.5.0]: https://github.com/Compuute/compuute-scan/releases/tag/v0.5.0
[0.3.1]: https://github.com/Compuute/compuute-scan/releases/tag/v0.3.1
[0.3.0]: https://github.com/Compuute/compuute-scan/releases/tag/v0.3.0
