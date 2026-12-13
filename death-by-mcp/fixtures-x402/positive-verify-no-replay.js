// Payment verified with no nonce store and no validity window — L1-044
const { facilitator } = require('./facilitator');

async function gate(req) {
  const paymentPayload = decodePayment(req.headers['x-payment']);
  const result = await facilitator.verify(paymentPayload);
  return result.isValid;
}

module.exports = { gate };
