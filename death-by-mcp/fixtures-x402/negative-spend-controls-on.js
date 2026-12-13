// x402 client keeping the default cap and registering a tighter policy — L1-048 clean
const { wrapFetchWithPayment, registerPolicy } = require('@x402/fetch');

registerPolicy({ maxAmount: '250000' });
const paidFetch = wrapFetchWithPayment(fetch, wallet, {
  spendControls: true,
});

module.exports = { paidFetch };
