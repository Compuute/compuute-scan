# Required body shadows the payment gate; probes see 422, never 402 — L1-046
from pydantic import BaseModel


class ScanRequest(BaseModel):
    github_url: str


async def scan_pay(body: ScanRequest, x_payment: str = ""):
    """x402 paid scan route."""
    return {"paymentRequirements": build_requirements(), "body": body}
