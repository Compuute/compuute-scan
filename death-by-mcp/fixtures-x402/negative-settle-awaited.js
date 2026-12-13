// Settlement awaited and branched on before the resource is produced — L1-043 clean
const { facilitator } = require('./facilitator');

async function handlePaidScan(req, res, paymentPayload) {
  const settlement = await facilitator.settle(paymentPayload);
  if (!settlement.success) {
    return res.status(402).json({ error: 'settlement_failed' });
  }
  return res.json({ report: await runScan(req.body.repo), settlement: settlement.txHash });
}

module.exports = { handlePaidScan };
