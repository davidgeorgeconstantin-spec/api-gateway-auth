import time
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Dict, Optional
from collections import defaultdict

SECRET = "senior-level-secret-key"

@dataclass
class Request:
    client_id: str
    path: str
    method: str
    token: Optional[str] = None
    body: dict = field(default_factory=dict)

@dataclass
class Response:
    status: int
    body: dict

class JWTManager:
    def create_token(self, client_id: str, ttl: int = 3600) -> str:
        payload = {"sub": client_id, "exp": int(time.time()) + ttl}
        payload_b = json.dumps(payload, separators=(",", ":")).encode()
        sig = hmac.new(SECRET.encode(), payload_b, hashlib.sha256).hexdigest()
        return f"{payload_b.hex()}.{sig}"

    def validate(self, token: str) -> Optional[str]:
        try:
            payload_hex, sig = token.split(".")
            payload_b = bytes.fromhex(payload_hex)
            expected = hmac.new(SECRET.encode(), payload_b, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            payload = json.loads(payload_b)
            if payload["exp"] < time.time():
                return None
            return payload["sub"]
        except Exception:
            return None

class RateLimiter:
    def __init__(self, max_requests: int = 10, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window = window_seconds
        self.buckets: Dict[str, list] = defaultdict(list)

    def allow(self, client_id: str) -> bool:
        now = time.time()
        self.buckets[client_id] = [t for t in self.buckets[client_id] if now - t < self.window]
        if len(self.buckets[client_id]) >= self.max_requests:
            return False
        self.buckets[client_id].append(now)
        return True

class APIGateway:
    def __init__(self):
        self.jwt = JWTManager()
        self.limiter = RateLimiter(max_requests=5, window_seconds=10)
        self.audit_log = []

    def handle(self, request: Request) -> Response:
        self.audit_log.append(f"{request.method} {request.path} from {request.client_id}")

        if not self.limiter.allow(request.client_id):
            return Response(429, {"error": "Rate limit exceeded"})

        if request.path != "/auth/token":
            client = self.jwt.validate(request.token or "")
            if not client:
                return Response(401, {"error": "Invalid or missing token"})

        if request.path == "/auth/token":
            token = self.jwt.create_token(request.client_id)
            return Response(200, {"token": token})

        if request.path == "/data":
            return Response(200, {"data": "protected resource", "client": request.client_id})

        return Response(404, {"error": "Not found"})

def main():
    print("=== API Gateway with Auth & Rate Limiting ===\n")
    gw = APIGateway()

    token_resp = gw.handle(Request(client_id="client-1", path="/auth/token", method="POST"))
    print(f"Token response: {token_resp.status}")
    token = token_resp.body.get("token", "")

    for i in range(7):
        resp = gw.handle(Request(client_id="client-1", path="/data", method="GET", token=token))
        print(f"Request {i+1}: {resp.status} — {resp.body}")

    print(f"\nAudit log entries: {len(gw.audit_log)}")

if __name__ == "__main__":
    main()
