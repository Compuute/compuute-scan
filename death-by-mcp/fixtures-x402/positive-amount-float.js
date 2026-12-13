// Quote built with floating point and interpolation — L1-041
function quote(usdPrice) {
  const maxAmountRequired = `${usdPrice * 1e6}`;
  return { x402Version: 2, maxAmountRequired };
}

module.exports = { quote };
