# X-Payment decoded with no size cap and no schema — L1-042
import base64
import json


def read_payment(request):
    raw = request.headers.get("X-Payment")
    payment_payload = json.loads(base64.b64decode(raw))
    return payment_payload
