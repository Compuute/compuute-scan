# Testnet network id sitting in the production quote path — L1-040
ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
NETWORK = "eip155:84532"

def payment_requirements(resource):
    return {
        "x402Version": 2,
        "accepts": [{"network": NETWORK, "asset": ASSET, "resource": resource}],
    }
