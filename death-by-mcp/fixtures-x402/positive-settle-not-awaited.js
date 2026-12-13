// settle() fired and forgotten, resource returned anyway — L1-043
const { facilitator } = require('./facilitator');

async function handlePaidScan(req, res, paymentPayload) {
  facilitator.settle(paymentPayload);
  res.json({ report: await runScan(req.body.repo) });
}

module.exports = { handlePaidScan };
