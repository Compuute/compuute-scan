// Ordinary code using the same verbs outside any payment surface.
// The x402 ruleset must stay silent here.
function verify(token) {
  return token.length > 0;
}

function settle(invoice) {
  invoice.closed = true;
  return invoice;
}

module.exports = { verify, settle };
