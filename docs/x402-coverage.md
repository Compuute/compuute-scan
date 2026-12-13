# x402 coverage map

What compuute-scan detects on the x402 agentic-payment surface, mapped against the public
security literature as of 2026-12-13.

This document exists because the x402 vulnerability record is unusually hard to consume.
The Foundation shipped fixes on 2026-08-18 without advisories, and the changelogs do not
label them as security fixes — so `npm audit` and the PyPI index do not flag the vulnerable
releases. Version comparison is the only detection path, and this scanner carries the
version table.

---

## Sources

| Ref | Source | Published | Contents |
|---|---|---|---|
| **V12/CSA** | V12 review, published via Cloud Security Alliance | 2026-10-22 | 25 findings in the x402 SDKs, 3 rated critical. Fixes landed 2026-08-18, confirmed 2026-08-20. No advisory published as of 2026-10-23. Status of the remaining 22 findings not publicly reported. |
| **arXiv-5** | *Five Attacks on x402 Agentic Payment Protocol*, arXiv 2605.11781 | — | 11 vulnerabilities across 5 classes. Audited 3 open-source SDKs and 4 production endpoints. |
| **GH-4038** | x402-foundation/x402 issue #4038 | — | `x402-express` 1.2.0: side-effect leak on failed settlement (High), `:param` route fail-open (Medium). Open, no maintainer response, no fix version. |

---

## Rule coverage

| Rule | Severity | Maps to | Evidence |
|---|---|---|---|
| **L1-039** Facilitator endpoint not pinned | critical | arXiv-5 Attack I-A (Byzantine facilitator) | Revert-grant rate rises from up to 5.18% with honest facilitators to **100%** under a Byzantine facilitator. Pinning the facilitator is what keeps the honest case honest. |
| **L1-040** Testnet network or facilitator outside test code | high | — | No published attack. Operational: mainnet USDC cannot verify against a testnet-only facilitator, and a testnet asset on a mainnet route gives resources away. Base mainnet USDC signs as `"USD Coin"`, Base Sepolia USDC as `"USDC"` — a network changed independently of its EIP-712 domain breaks every client signature and surfaces as what looks like a bad API key. |
| **L1-041** Amount built by interpolation or float math | high | V12/CSA finding 1 (adjacent) | The uncapped-spending finding is the client side of the same problem: whatever influences the quoted amount decides what moves. |
| **L1-042** `X-Payment` decoded without size or schema validation | high | V12/CSA finding 2 (adjacent) | The Solana facilitator accepted `ApproveChecked` as `TransferChecked` because it did not check the instruction-type byte — a payload field read without validation. Same class, different field. |
| **L1-043** Settlement not awaited before serving | critical | arXiv-5 Attack I-A; **GH-4038 issue 1** | `x402-express` calls `next()` before settlement completes, so handler side effects persist even when the client gets a 402. A commenter reports the same ordering in `@x402/express` 2.28.0; unconfirmed by maintainers. |
| **L1-044** Verification without replay or expiry check | critical | **arXiv-5 Attack II** | A single payment produced **248 grants** against live endpoints where the server did not record the payment id atomically before releasing the resource. |
| **L1-045** Payment requirements derived from request input | high | arXiv-5 Attack IV (server selection) | Metadata gaming biased agent selection toward a crafted server in 71.8% of trials, and 60.2% with five Sybils. A manifest an attacker can influence is the same lever. |
| **L1-046** Required body ahead of the payment gate | medium | — | Availability, not exploitation: body-less discovery probes get a framework 422 before the gate runs and conclude the endpoint takes no payment. Verify with `npx awal x402 details <url>`. |
| **L1-047** No spend cap in x402 code | medium | **V12/CSA finding 1** | Before 2.23.0 the default client took the first payment option offered, so a hostile API could request the wallet's full balance of a supported token. |
| **L1-048** Spend controls explicitly disabled | critical | **V12/CSA remediation** | `spendControls: false` turns off the per-payment cap and stablecoin allowlist added in 2.23.0, restoring the pre-fix behaviour. CSA calls this out explicitly as something to search for. |
| **L0-CVE** x402 SDK version table | critical/high | **V12/CSA findings 1-4** | See below. |

---

## Vulnerable SDK versions (L0-CVE table)

Carried in `src/dependency-checks.js`. No CVE identifiers exist for these; the ids below are
local references to the V12/CSA review.

| Package | Fixed in | Severity | Issue |
|---|---|---|---|
| `@x402/fetch` | 2.23.0 | critical | Uncapped spending — client accepts the first payment option offered |
| `@x402/axios` | 2.23.0 | critical | Uncapped spending — same client default |
| `@x402/svm` | 2.23.0 | critical | Complete payment bypass — `ApproveChecked` accepted as `TransferChecked` (affects 2.0.0-2.22.0, TypeScript only) |
| `@x402/extensions` | 2.23.0 | critical | Cross-site signature — SIWx domain and URI taken from the server's 402 response without checking them against the contacted site |
| `@x402/core` | 2.27.0 | high | Payment bypass in the core policy layer (fixed September 2026) |

### Deliberate gaps

Coverage stops where the public record stops. These are not oversights:

- **Python and Go SDKs.** Fixes shipped 2026-08-18 for the same three criticals, but the CSA
  note does not publish the fixed version numbers. A version table needs an exact boundary,
  so no entry was added rather than a guessed one. Check these manually against the
  2026-08-18 release.
- **`x402-express` 1.2.0.** Reported in GH-4038, open, with no fix version. A `below:` entry
  needs a fix version. L1-043 catches the underlying ordering in source instead.
- **The other 22 V12 findings.** Status not publicly reported. Not mapped.
- **arXiv-5 Attack I-B (settlement preemption)** and **Attack III (HTTP/proxy confusion)**
  have no reliable static signature. I-B is a property of the Permit2 `settle()` call not
  being bound to a caller; III lives in proxy and CDN configuration, not application source.
  Both belong in a manual review, not a scanner.

---

## Honesty pin

Everything above is pattern matching. compuute-scan reads syntax, not data provenance, and
its raw false-positive rate is ~90% before triage (see [FP-RATES.md](FP-RATES.md)). A finding
here means "a human who knows this protocol should look at this line", not "this endpoint is
exploitable".

The published volume data is worth holding alongside the risk picture: daily x402
transactions fell roughly 92% between December 2025 and March 2026, and after screening for
self-payments and bulk flows, independent estimates put genuinely agentic volume in the low
hundreds of thousands to low millions of dollars cumulatively. The attack surface is real and
measured; the market on it is early. Size the engagement accordingly.
