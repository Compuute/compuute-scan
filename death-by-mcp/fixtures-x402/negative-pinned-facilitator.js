// Facilitator pinned to one HTTPS origin, no env indirection — L1-039 clean
const FACILITATOR = 'https://api.cdp.coinbase.com/platform/v2/x402';

async function verifyPaymentHeader(paymentPayload) {
  const res = await fetch(FACILITATOR + '/verify', {
    method: 'POST',
    body: JSON.stringify({ x402Version: 2, paymentPayload }),
  });
  return res.json();
}

module.exports = { verifyPaymentHeader };
