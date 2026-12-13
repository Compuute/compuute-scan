# Optional body lets a body-less x402 probe reach the 402 — L1-046 clean
from typing import Optional

from pydantic import BaseModel


class ScanRequest(BaseModel):
    github_url: str


async def scan_pay(body: Optional[ScanRequest] = None, x_payment: str = ""):
    """x402 paid scan route."""
    if x_payment and body is None:
        return {"error": "missing_body"}
    return {"paymentRequirements": build_requirements()}
