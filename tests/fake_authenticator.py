"""Test-only software "YubiKey": produces the same tokens the register page does.

Pure Python (no third-party deps). NOT constant time – never use outside tests.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass

from mldsa_signer import SigningKey
from yubikey_pr_gate import p256
from yubikey_pr_gate.core import PQ_CONTEXT, b64u_encode, jwk_thumbprint

ORIGIN = "https://aurelijus.banelis.lt"
RP_ID = "aurelijus.banelis.lt"


@dataclass
class FakeKey:
    d: int
    reviewer: str
    rp_id: str = RP_ID
    origin: str = ORIGIN
    sign_count: int = 0
    pq: "SigningKey | None" = None

    @classmethod
    def generate(cls, reviewer: str, **kw) -> "FakeKey":
        return cls(secrets.randbelow(p256.N - 1) + 1, reviewer, **kw)

    @property
    def jwk(self) -> dict:
        x, y = p256._mul(self.d, p256.G)  # type: ignore[misc]
        return {"crv": "P-256", "kty": "EC", "x": b64u_encode(x.to_bytes(32, "big")), "y": b64u_encode(y.to_bytes(32, "big"))}

    @property
    def kid(self) -> str:
        return jwk_thumbprint(self.jwk)

    def trusted_entry(self) -> dict:
        entry = {"reviewer": self.reviewer, "kid": self.kid, "jwk": self.jwk, "rp_id": self.rp_id, "origins": [self.origin]}
        if self.pq:
            entry["pq"] = {"alg": "ML-DSA-65", "kid": self.pq_kid, "pub": b64u_encode(self.pq.public_key)}
        return entry

    @property
    def pq_kid(self) -> str:
        return b64u_encode(hashlib.sha256(self.pq.public_key).digest())

    def pq_trailer(self, token: str, name: str = "Review-Signature-PQ") -> str:
        return f"{name}: {self.pq_kid}.{b64u_encode(self.pq.sign(token.encode(), PQ_CONTEXT))}"

    def _sign(self, msg: bytes) -> bytes:
        z = int.from_bytes(hashlib.sha256(msg).digest(), "big") % p256.N
        while True:
            k = secrets.randbelow(p256.N - 1) + 1
            r = p256._mul(k, p256.G)[0] % p256.N  # type: ignore[index]
            s = pow(k, -1, p256.N) * (z + r * self.d) % p256.N
            if r and s:
                return p256.rs_to_der(r, s)

    def token(
        self,
        repo: str,
        pr: int,
        head_sha: str,
        *,
        iat: int | None = None,
        aud: str = "yubikey-pr-gate",
        decision: str = "approve",
        flags: int = 0x01,
        origin: str | None = None,
        rp_id: str | None = None,
        tamper_payload: dict | None = None,
        top_origin: str | None = None,
    ) -> str:
        return self.assertion(
            "review+webauthn",
            {"aud": aud, "decision": decision, "repo": repo, "pr": pr, "head_sha": head_sha},
            iat=iat, flags=flags, origin=origin, rp_id=rp_id, tamper_payload=tamper_payload, top_origin=top_origin,
        )

    def statement(self, text: str, *, decision: str = "approve", aud: str = "yubikey-statement", **kw) -> str:
        token = self.assertion("statement+webauthn", {"aud": aud, "decision": decision, "text": text}, **kw)
        return f"{text}\n\nDecision: {decision}\nStatement-Signature: {token}\n"

    def assertion(
        self,
        typ: str,
        claims: dict,
        *,
        iat: int | None = None,
        flags: int = 0x01,
        origin: str | None = None,
        rp_id: str | None = None,
        tamper_payload: dict | None = None,
        top_origin: str | None = None,
    ) -> str:
        header = {"alg": "ES256", "typ": typ, "kid": self.kid}
        payload = {"iss": self.origin, "sub": self.reviewer, "iat": int(time.time()) if iat is None else iat, **claims}
        h = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
        p = b64u_encode(json.dumps(payload, separators=(",", ":")).encode())
        challenge = b64u_encode(hashlib.sha256(f"{h}.{p}".encode()).digest())
        client = {"type": "webauthn.get", "challenge": challenge, "origin": origin or self.origin, "crossOrigin": False}
        if top_origin:
            client.update(crossOrigin=True, topOrigin=top_origin)
        cdj = json.dumps(client, separators=(",", ":")).encode()
        self.sign_count += 1
        ad = hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([flags]) + self.sign_count.to_bytes(4, "big")
        sig = self._sign(ad + hashlib.sha256(cdj).digest())
        if tamper_payload is not None:
            p = b64u_encode(json.dumps({**payload, **tamper_payload}, separators=(",", ":")).encode())
        return ".".join([h, p, b64u_encode(ad), b64u_encode(cdj), b64u_encode(sig)])

    def trailers(self, *a, **kw) -> str:
        pub = json.dumps({**self.jwk, "kid": self.kid}, separators=(",", ":"))
        return f"Review-Public-Key: {pub}\nReview-Signature: {self.token(*a, **kw)}"
