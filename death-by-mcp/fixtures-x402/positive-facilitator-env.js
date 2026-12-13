// x402 facilitator read straight from env, no origin pinning — L1-039
const FACILITATOR = process.env.X402_FACILITATOR_URL;

async function verifyPaymentHeader(header) {
  const res = await fetch(`${FACILITATOR}/verify`, {
    method: 'POST',
    body: JSON.stringify({ x402Version: 2, paymentPayload: header }),
  });
  return res.json();
}

module.exports = { verifyPaymentHeader };
