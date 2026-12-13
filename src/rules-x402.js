// ─────────────────────────────────────────────
// Security Rules — x402 / agentic payment surface (L1)
//
// Scope: HTTP 402 payment flows where an autonomous agent pays a service
// directly (Coinbase x402 v2, CDP facilitator, Base/USDC settlement).
//
// These rules only fire inside files that already reference the x402
// surface — see X402_MARKER / inX402Context below. Without that gate the
// generic tokens (amount, verify, settle, payTo) would match ordinary
// billing code in every repository.
//
// Severity reflects financial impact: a payment gate that can be bypassed
// or replayed is a direct loss of funds, not a theoretical exposure.
// ─────────────────────────────────────────────

// Markers that put a file inside the x402 payment surface.
const X402_MARKER = /x402|X-?PAYMENT|payment[-_]?requirements|payment[-_]?payload|maxAmountRequired|\bpayTo\b|\bpay_to\b|HTTPFacilitatorClient|\bfacilitator\b/i;

// Cached per `lines` array — scanFile splits a file once and reuses the
// same array for every rule, so each file is classified once.
const _x402ContextCache = new WeakMap();

function inX402Context(lines) {
  if (_x402ContextCache.has(lines)) return _x402ContextCache.get(lines);
  let found = false;
  for (let i = 0; i < lines.length; i++) {
    if (X402_MARKER.test(lines[i])) { found = true; break; }
  }
  _x402ContextCache.set(lines, found);
  return found;
}

function isComment(line) {
  return /^\s*\/\//.test(line) || /^\s*\*/.test(line) || /^\s*\/\*/.test(line) || /^\s*#/.test(line);
}

const X402_CONTEXT_CHECK = (lines) => inX402Context(lines);

const L1_X402_RULES = [
  {
    id: 'L1-039',
    title: 'x402 facilitator endpoint not pinned',
    layer: 'L1',
    severity: 'critical',
    owasp: 'A08:2021 Software and Data Integrity Failures',
    cwe: 'CWE-494',
    nis2: 'Art. 21(2)(d) — Supply chain security',
    dora: 'Art. 28 — ICT third-party risk',
    description:
      'PATTERN MATCH — the facilitator is the only party that tells this service whether a ' +
      'payment verified and settled. If its base URL is read from unvalidated environment or ' +
      'config, or is reached over plaintext HTTP, anyone who can set that value or sit on the ' +
      'path can return {"isValid": true} for payments that never happened. The resource is then ' +
      'served for free, and the loss is silent — the service believes it was paid. Manual triage ' +
      'required: an env var that is pinned at deploy time and allowlisted is acceptable.',
    recommendation:
      'Pin the facilitator to an allowlist of exact HTTPS origins (e.g. ' +
      'https://api.cdp.coinbase.com/platform/v2/x402) and reject anything else at startup rather ' +
      'than at request time. Verify the facilitator response is authenticated (CDP API-key JWT), ' +
      'not merely well-formed JSON. Never accept http:// for a settlement oracle.',
    test: (line) => {
      if (isComment(line)) return false;
      if (!/facilitator/i.test(line)) return false;
      // http:// followed by a host — a bare "http://" scheme literal (string
      // stripping, prefix comparison) is not a plaintext endpoint
      if (/http:\/\/[A-Za-z0-9]/.test(line)) return true;
      return /(process\.env|os\.environ|os\.getenv|getenv|Deno\.env|viper\.Get|std::env::var)/.test(line);
    },
    guards: [
      /FACILITATOR_ALLOWLIST|allowlist|allowList|ALLOWED_FACILITATORS/i,
      /startsWith\s*\(\s*['"]https:\/\//,
      /\bassert\b.*https:\/\//,
      /https:\/\/api\.cdp\.coinbase\.com/,
    ],
    contextCheck: X402_CONTEXT_CHECK,
  },
  {
    id: 'L1-040',
    title: 'Testnet payment network or facilitator in a non-test source file',
    layer: 'L1',
    severity: 'high',
    owasp: 'A05:2021 Security Misconfiguration',
    cwe: 'CWE-1188',
    nis2: 'Art. 21(2)(d) — Network security',
    description:
      'PATTERN MATCH — a testnet chain id, testnet asset address or testnet-only facilitator ' +
      'appearing outside test code. Two failure modes, both real: quoting mainnet USDC against a ' +
      'facilitator that only serves a testnet means no payment can ever verify, and quoting a ' +
      'testnet asset on a mainnet route means the service hands out resources for worthless ' +
      'tokens. The asset address and the EIP-712 signing domain must be selected together with ' +
      'the network — Base mainnet USDC signs as "USD Coin", Base Sepolia USDC signs as "USDC", so ' +
      'a network changed independently of its domain breaks every client signature and surfaces ' +
      'as what looks like a bad API key.',
    recommendation:
      'Hold network id, asset address and EIP-712 domain in one table keyed by CAIP-2 id, and ' +
      'select all three with a single lookup. Fail closed on an unknown or blank network rather ' +
      'than falling back silently. Keep testnet values behind an explicit environment switch that ' +
      'is asserted against the deployment target at startup.',
    test: (line) => {
      if (isComment(line)) return false;
      if (/eip155:84532|base-sepolia|baseSepolia/i.test(line)) return true;
      // x402.org facilitator serves Base Sepolia only
      if (/x402\.org\/facilitator/i.test(line)) return true;
      return false;
    },
    guards: [
      /NETWORKS\s*\[|NETWORKS\.get|NETWORK_TABLE/,
      /process\.env\.X402_NETWORK|X402_NETWORK/,
      /\btest(net)?\b.*\b(only|rehearsal|fixture)\b/i,
    ],
    // Test suites legitimately pin testnet values — that is what they are for
    skipPathPattern: /(^|[\\/])(tests?|__tests__|spec|fixtures?[^\\/]*)[\\/]|(^|[\\/])(test_[^\\/]+|[^\\/]+[._]test)\.[a-z]+$/i,
    contextCheck: X402_CONTEXT_CHECK,
  },
  {
    id: 'L1-041',
    title: 'Payment amount built by interpolation or floating-point arithmetic',
    layer: 'L1',
    severity: 'high',
    owasp: 'A04:2021 Insecure Design',
    cwe: 'CWE-682',
    nis2: 'Art. 21(2)(e) — Secure development',
    dora: 'Art. 9 — Protection and prevention',
    description:
      'PATTERN MATCH — x402 quotes amounts in atomic units as a decimal string (USDC has six ' +
      'decimals). Building that value with floating-point arithmetic loses precision at the edge ' +
      'and can quote a price the service did not intend; building it by string interpolation from ' +
      'a non-constant lets whatever feeds the template influence what the agent is asked to pay, ' +
      'and influence it downward. Manual triage required: a constant interpolated into a log line ' +
      'is noise, the same pattern inside the 402 body is not.',
    recommendation:
      'Compute amounts as integers (BigInt, int, decimal.Decimal) in atomic units and serialise ' +
      'with toString(). Derive the quote from a server-side constant or price table only — never ' +
      'from request input — and assert the final value against a maximum before it is signed into ' +
      'the payment requirements.',
    test: (line) => {
      if (isComment(line)) return false;
      const isAmountField = /(maxAmountRequired|amountRequired|atomicAmount|\bpayTo\b|\bpay_to\b)/.test(line)
        || (/\b(amount|price)\b/i.test(line) && /\b(usdc|payment|x402|atomic)\b/i.test(line));
      if (!isAmountField) return false;
      // Prose carrying a formatted price (log lines, error text, docs) is not
      // the quote. Three or more plain words inside the literal means prose.
      if (/[A-Za-z]{2,}[.,:;!?]?\s+[A-Za-z]{2,}[.,:;!?]?\s+[A-Za-z]{2,}/.test(line.replace(/\$\{[^}]*\}/g, '').replace(/\{[^}]*\}/g, ''))) return false;
      if (/`[^`]*\$\{/.test(line)) return true;                       // JS template literal
      if (/f['"][^'"]*\{/.test(line)) return true;                     // Python f-string
      if (/(parseFloat|toFixed|Number\s*\(|float\s*\()/.test(line)) return true;
      if (/[\d)]\s*[*/]\s*(1e\d|10\s*\*\*|Math\.pow)/.test(line)) return true;
      return false;
    },
    guards: [
      /BigInt\s*\(|\bbigint\b/i,
      /decimal\.Decimal|from decimal import/,
      /\btoString\s*\(\s*\)/,
    ],
    contextCheck: X402_CONTEXT_CHECK,
  },
  {
    id: 'L1-042',
    title: 'X-Payment header decoded without size or schema validation',
    layer: 'L1',
    severity: 'high',
    owasp: 'A03:2021 Injection',
    cwe: 'CWE-20',
    nis2: 'Art. 21(2)(e) — Secure development',
    description:
      'PATTERN MATCH — the X-Payment header is attacker-supplied base64 that expands into a ' +
      'structured object before any payment has been proven. Decoding it without a byte limit ' +
      'gives an unauthenticated caller a memory amplifier on an endpoint that by design accepts ' +
      'traffic from strangers; parsing it without a schema means downstream code reads fields ' +
      'that may be absent, of the wrong type, or deeply nested.',
    recommendation:
      'Cap the raw header length before decoding, then parse into a typed schema (the official ' +
      'x402 PaymentPayload model, zod, or pydantic) and reject anything that does not match. ' +
      'Treat every field as untrusted until the facilitator has verified the payload.',
    test: (line) => {
      if (isComment(line)) return false;
      const paymentCtx = /(x-?payment|paymentPayload|payment_payload|paymentHeader)/i.test(line);
      if (!paymentCtx) return false;
      return /(Buffer\.from\s*\([^)]*base64|atob\s*\(|b64decode\s*\(|base64\.(StdEncoding|URLEncoding)|JSON\.parse\s*\(|json\.loads\s*\()/.test(line);
    },
    guards: [
      /z\.object|zod/i,
      /pydantic|BaseModel|model_validate/,
      /PaymentPayload\b/,
      /\.length\s*[<>]|len\s*\(.*\)\s*[<>]|MAX_(HEADER|PAYLOAD)_(SIZE|BYTES)/i,
      /content-length/i,
    ],
    contextCheck: X402_CONTEXT_CHECK,
  },
  {
    id: 'L1-043',
    title: 'Settlement call not awaited before the paid resource is served',
    layer: 'L1',
    severity: 'critical',
    owasp: 'A04:2021 Insecure Design',
    cwe: 'CWE-696',
    nis2: 'Art. 21(2)(e) — Secure development',
    dora: 'Art. 9 — Protection and prevention',
    description:
      'PATTERN MATCH — settle() moves the funds. Called without await (or its language ' +
      'equivalent), the handler returns the paid resource while settlement is still in flight and ' +
      'never learns whether it failed. On an irreversible rail there is no chargeback to fall back ' +
      'on: the work is delivered, the money is not there, and nothing in the logs says so. Manual ' +
      'triage required for synchronous languages where no await is expected.',
    recommendation:
      'Await settlement and branch on its result before producing the response body. Treat a ' +
      'failed or timed-out settlement as a 402, not a 200. Record the settlement reference ' +
      'alongside the delivered resource so the two can be reconciled later.',
    test: (line) => {
      if (isComment(line)) return false;
      // Lowercase call sites only — SettleResponse(...) in a type annotation
      // or a docstring is not a settlement call
      if (!/(?:^|[^A-Za-z0-9_])settle[a-z_]*\(/.test(line)) return false;
      // Definitions and imports, not call sites
      if (/^\s*(async\s+)?(def|function|fn|func)\s/.test(line)) return false;
      if (/^\s*(export\s+)?(const|let|var)\s+\w*settle\w*\s*=/i.test(line)) return false;
      if (/\b(import|from|require)\b/.test(line)) return false;
      // Already sequenced
      if (/\bawait\b|\.then\s*\(|\byield\b|\.await\b|Promise\.all|asyncio\.(gather|run)/.test(line)) return false;
      return true;
    },
    // No guards: the test is line-local and an await elsewhere in the same
    // function does not sequence this call. A nearby await would otherwise
    // downgrade exactly the case this rule exists to catch.
    contextCheck: X402_CONTEXT_CHECK,
  },
  {
    id: 'L1-044',
    title: 'Payment verification without visible replay or expiry check',
    layer: 'L1',
    severity: 'critical',
    owasp: 'A07:2021 Identification and Authentication Failures',
    cwe: 'CWE-294',
    capec: 'CAPEC-60',
    nis2: 'Art. 21(2)(i) — Authentication',
    dora: 'Art. 9 — Protection and prevention',
    description:
      'PATTERN MATCH — a signed x402 payment payload is a bearer credential. Nothing in the ' +
      'signature stops the same payload being presented again unless the service tracks the nonce ' +
      'and enforces the validAfter/validBefore window. Without that, one real payment buys ' +
      'unlimited calls, and the agent operator never sees a second charge. This is measured, not ' +
      'theoretical: academic testing against live x402 endpoints produced 248 grants from a single ' +
      'payment where the server did not record the payment id atomically before releasing the ' +
      'resource (arXiv 2605.11781, Attack II).',
    recommendation:
      'Persist each accepted nonce with its expiry and reject repeats atomically (a conditional ' +
      'write, not read-then-write). Enforce validAfter/validBefore against server time with a ' +
      'narrow skew allowance. Scope the nonce store per payTo address so one tenant cannot evict ' +
      "another's entries.",
    test: (line) => {
      if (isComment(line)) return false;
      if (!/\b(verify|verifyPayment|verify_payment|verifyPaymentHeader)\s*\(/i.test(line)) return false;
      if (/^\s*(async\s+)?(def|function|fn|func)\s/.test(line)) return false;
      if (/\b(import|from|require)\b/.test(line)) return false;
      return true;
    },
    guards: [
      /\bnonce\b/i,
      /validAfter|validBefore|valid_after|valid_before/i,
      /\breplay\b/i,
      /usedNonces|used_nonces|seenNonces|seen_nonces|idempotenc/i,
      /\bexpir|\bdeadline\b|\bttl\b/i,
      /\bclaim\w*\s*\(|payment_guard|paymentGuard|replay_guard/i,
    ],
    contextCheck: X402_CONTEXT_CHECK,
  },
  {
    id: 'L1-045',
    title: 'x402 payment requirements derived from request input',
    layer: 'L1',
    severity: 'high',
    owasp: 'A01:2021 Broken Access Control',
    cwe: 'CWE-472',
    nis2: 'Art. 21(2)(e) — Secure development',
    description:
      'PATTERN MATCH — payTo, asset, network or amount taken from the request that is being ' +
      'quoted. The caller then chooses who gets paid, in what, and how much. The same applies to ' +
      'a /.well-known/x402 manifest built from request state: discovery clients cache what they ' +
      'read there, so a poisoned manifest redirects payments from every agent that found the ' +
      'service through it, not only the one that sent the request.',
    recommendation:
      'Build payment requirements from server-side configuration only. Let the request select a ' +
      'product or tier by opaque identifier, then look up payTo, asset, network and amount from a ' +
      'table. Serve the discovery manifest from the same static configuration.',
    test: (line) => {
      if (isComment(line)) return false;
      const field = /(payTo|pay_to|paymentRequirements|payment_requirements|['"]asset['"]|['"]network['"]|maxAmountRequired)/.test(line);
      if (!field) return false;
      return /(req\.(query|body|params|headers)|request\.(query|args|json|headers|GET|POST)|ctx\.(query|request)|r\.URL\.Query|searchParams\.get)/.test(line);
    },
    guards: [
      /CONFIG\.|config\.|settings\.|os\.environ|process\.env/,
      /PRICE_TABLE|PRODUCTS\[|TIERS\[/i,
    ],
    contextCheck: X402_CONTEXT_CHECK,
  },
  {
    id: 'L1-046',
    title: 'Paid route validates a required body before the payment gate',
    layer: 'L1',
    severity: 'medium',
    owasp: 'A05:2021 Security Misconfiguration',
    cwe: 'CWE-754',
    nis2: 'Art. 21(2)(c) — Business continuity',
    description:
      'PATTERN MATCH — x402 discovery clients probe an endpoint with no request body and read the ' +
      '402 challenge to learn the price. When the handler declares a required body, the framework ' +
      'validation layer answers 422 before the payment gate ever runs, and the probe concludes the ' +
      'endpoint takes no payment. The service is then invisible to every paying agent while ' +
      'looking entirely healthy from the inside. Verify with: npx awal x402 details <url>.',
    recommendation:
      'Make the request body optional on payment-gated routes so a body-less probe reaches the ' +
      '402. Require the body only once a payment is actually presented, and answer that case with ' +
      'a distinct error (422 missing_body) rather than a second payment challenge — a client that ' +
      'forgot the body should not be told to pay twice.',
    multiLineTest: (lines, i) => {
      const line = lines[i];
      if (/^\s*#/.test(line)) return false;
      if (!/^\s*async\s+def\s+\w*(pay|paid|x402)\w*\s*\(/i.test(line)) return false;
      // Gather the signature (may wrap across lines)
      let sig = '';
      for (let j = i; j < Math.min(i + 8, lines.length); j++) {
        sig += lines[j];
        if (/\)\s*(->.*)?:\s*$/.test(lines[j])) break;
      }
      if (/Optional\[|=\s*None|\|\s*None|Body\s*\(\s*None/.test(sig)) return false;
      // A parameter annotated with a model type and no default
      return /:\s*[A-Z]\w+\s*[,)]/.test(sig);
    },
    guards: [
      /Optional\[/,
      /=\s*None/,
      /payment_required|require_payment|x402_gate/i,
    ],
    contextCheck: X402_CONTEXT_CHECK,
  },
];

const L1_X402_SPEND_CONTROL_RULE = {
  id: 'L1-048',
  title: 'x402 SDK spend controls explicitly disabled',
  layer: 'L1',
  severity: 'critical',
  owasp: 'A04:2021 Insecure Design',
  cwe: 'CWE-770',
  nis2: 'Art. 21(2)(e) — Secure development',
  dora: 'Art. 9 — Protection and prevention',
  description:
    'The x402 client SDKs gained a default spending policy in 2.23.0 — a per-payment cap and a ' +
    'stablecoin allowlist — after a review found the earlier default would accept whatever a ' +
    'server asked for, up to the wallet balance. Setting spendControls to false turns that policy ' +
    'off and restores the behaviour the cap was added to prevent. A custom payment selector that ' +
    'bypasses the policy layer has the same effect.',
  recommendation:
    'Leave spend controls on. If the default cap is too low for the workload, raise it through a ' +
    'registered policy (registerPolicy / register_policy) that still rejects amounts above a fixed ' +
    'limit, rather than disabling the policy layer. Fund agent wallets with short-term working ' +
    'balances only, so the cap is not the sole control.',
  test: (line) => {
    if (isComment(line)) return false;
    return /spend[_-]?[Cc]ontrols\s*[:=]\s*(false|False|0)\b/.test(line);
  },
  contextCheck: X402_CONTEXT_CHECK,
};

L1_X402_RULES.push(L1_X402_SPEND_CONTROL_RULE);

// Negative check — fires when the pattern is absent from the whole codebase.
// Gated on x402 context so it stays silent in repositories that take no payments.
const L1_X402_NEGATIVE_RULES = [
  {
    id: 'L1-047',
    title: 'No spend cap found in x402 payment code',
    layer: 'L1',
    severity: 'medium',
    owasp: 'A04:2021 Insecure Design',
    cwe: 'CWE-770',
    nis2: 'Art. 21(2)(e) — Secure development',
    dora: 'Art. 9 — Protection and prevention',
    description:
      'No maximum payment amount, spend cap or budget constant was detected anywhere in a ' +
      'codebase that handles x402 payments. A spend cap is the control that turns a pricing bug, ' +
      'a prompt injection or a runaway retry loop into a bounded loss instead of an open-ended ' +
      'one. On an irreversible settlement rail it is the only control that still works after the ' +
      'funds have moved.',
    recommendation:
      'Define an explicit per-request maximum and a rolling per-period budget, assert every quote ' +
      'and every outbound payment against both, and fail closed when either is exceeded. Keep the ' +
      'cap in configuration that is reviewed, not in the call site. On the x402 client SDKs from ' +
      '2.23.0 a default per-payment cap and stablecoin allowlist exist — check that nothing has ' +
      'turned them off (see L1-048) before treating the default as sufficient.',
    // maxAmountRequired is the x402 quote field, not a cap — excluded deliberately.
    pattern: /(MAX_(PAYMENT|AMOUNT|SPEND|USDC|PRICE)|maxAmount(?!Required)|max_amount|maxPrice|max_price|spendCap|spend_cap|spendingLimit|spending_limit|paymentBudget|payment_budget)/i,
    contextRequired: 'x402',
  },
];
