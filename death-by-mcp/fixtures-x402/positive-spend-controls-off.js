// x402 client with the default spending policy turned off — L1-048
const { wrapFetchWithPayment } = require('@x402/fetch');

const paidFetch = wrapFetchWithPayment(fetch, wallet, {
  spendControls: false,
});

module.exports = { paidFetch };
