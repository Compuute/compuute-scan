// Caller chooses who gets paid — L1-045
function buildRequirements(req) {
  return {
    x402Version: 2,
    payTo: req.query.payTo,
    asset: req.query.asset,
    maxAmountRequired: '100000',
  };
}

module.exports = { buildRequirements };
