"""Parse and verify hardware-backed review signatures in commit messages.

Signature token (one per reviewer, in a ``Review-Signature:`` trailer)::

    <b64u(header)>.<b64u(payload)>.<b64u(authenticatorData)>.<b64u(clientDataJSON)>.<b64u(DER signature)>

* ``header``  – ``{"alg":"ES256","typ":"review+webauthn","kid":<RFC 7638 thumbprint>}``
* ``payload`` – what the human approved (repo, PR number, head SHA, ...)
* The WebAuthn challenge is ``SHA-256(b64u(header) "." b64u(payload))``, so the
  authenticator signature transitively covers header and payload.
* The authenticator signs ``authenticatorData || SHA-256(clientDataJSON)``
  (standard WebAuthn assertion), with the "user present" flag proving that
  somebody physically touched the key.

See docs/FORMAT.md for the full specification.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

from . import p256

SIGNATURE_TRAILER = "Review-Signature"
PUBLIC_KEY_TRAILER = "Review-Public-Key"
TOKEN_TYP = "review+webauthn"

FLAG_UP = 0x01  # user present (button touched)
FLAG_UV = 0x04  # user verified (PIN / biometrics)


class GateError(Exception):
    """Raised for configuration errors (not for invalid signatures)."""


# --------------------------------------------------------------------------- #
# Encoding helpers
# --------------------------------------------------------------------------- #


def b64u_decode(s: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("invalid base64url characters")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except binascii.Error as exc:  # pragma: no cover - regex catches most
        raise ValueError(str(exc)) from exc


def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 JWK thumbprint (SHA-256, base64url) for an EC key."""
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    return b64u_encode(hashlib.sha256(canonical.encode()).digest())


def jwk_to_point(jwk: dict[str, Any]) -> tuple[int, int]:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("only EC P-256 keys are supported")
    x = b64u_decode(jwk["x"])
    y = b64u_decode(jwk["y"])
    if len(x) != 32 or len(y) != 32:
        raise ValueError("bad P-256 coordinate length")
    pt = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
    if not p256.is_on_curve(pt):
        raise ValueError("public key is not on P-256")
    return pt


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


@dataclass
class TrustedKey:
    kid: str
    reviewer: str
    jwk: dict[str, Any]
    rp_id: str
    origins: list[str]
    point: tuple[int, int] = field(repr=False, default=(0, 0))

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TrustedKey":
        jwk = d["jwk"]
        kid = jwk_thumbprint(jwk)
        if d.get("kid") and d["kid"] != kid:
            raise GateError(f"trusted key {d.get('reviewer')!r}: kid does not match JWK thumbprint")
        if not d.get("rp_id") or not d.get("origins"):
            raise GateError(f"trusted key {kid}: rp_id and origins are required")
        return cls(
            kid=kid,
            reviewer=d.get("reviewer") or kid,
            jwk=jwk,
            rp_id=d["rp_id"],
            origins=list(d["origins"]),
            point=jwk_to_point(jwk),
        )


def load_trusted_keys(data: dict[str, Any] | list[Any]) -> dict[str, TrustedKey]:
    entries = data["keys"] if isinstance(data, dict) else data
    keys: dict[str, TrustedKey] = {}
    for entry in entries:
        k = TrustedKey.from_dict(entry)
        keys[k.kid] = k
    return keys


@dataclass
class Policy:
    audience: str = "yubikey-pr-gate"
    min_signatures: int = 1
    require_user_verification: bool = False
    max_age_seconds: int | None = 14 * 24 * 3600
    clock_skew_seconds: int = 300
    repository: str | None = None
    protected_paths: list[str] = field(default_factory=lambda: ["**"])
    binding: str = "merge-parent"  # merge-parent | expected | none
    verify_merge_tree: bool = True
    # Cross-origin assertions (sign page framed by the browser extension's
    # side panel) are accepted only when the top-level origin is listed,
    # e.g. "chrome-extension://lmeemanoeannmljafpkejdiehldjojdn".
    allowed_top_origins: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Policy":
        known = set(cls.__dataclass_fields__)
        unknown = set(d) - known - {"$schema", "comment"}
        if unknown:
            raise GateError(f"unknown policy keys: {sorted(unknown)}")
        p = cls(**{k: v for k, v in d.items() if k in known})
        if p.binding not in ("merge-parent", "expected", "none"):
            raise GateError(f"unknown binding {p.binding!r}")
        if p.min_signatures < 1:
            raise GateError("min_signatures must be >= 1")
        return p


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #


def extract_trailers(message: str, name: str) -> list[str]:
    """Return values of ``name:`` lines, joining indented continuation lines.

    Whitespace inside a value is removed so that a token wrapped by an editor
    still verifies.
    """
    values: list[str] = []
    current: list[str] | None = None
    prefix = name.lower() + ":"
    for line in message.splitlines():
        if line.lower().startswith(prefix):
            if current is not None:
                values.append("".join(current))
            current = [line[len(prefix) :].strip()]
        elif current is not None and line[:1] in (" ", "\t") and line.strip():
            current.append(line.strip())
        else:
            if current is not None:
                values.append("".join(current))
            current = None
    if current is not None:
        values.append("".join(current))
    return [re.sub(r"\s+", "", v) for v in values]


@dataclass
class ParsedToken:
    raw: str
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    authenticator_data: bytes
    client_data_json: bytes
    client_data: dict[str, Any]
    signature_der: bytes


def parse_token(token: str) -> ParsedToken:
    parts = token.split(".")
    if len(parts) != 5:
        raise ValueError(f"expected 5 dot-separated parts, got {len(parts)}")
    h_b64, p_b64, ad_b64, cd_b64, sig_b64 = parts
    header = json.loads(b64u_decode(h_b64))
    payload = json.loads(b64u_decode(p_b64))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("header and payload must be JSON objects")
    cdj = b64u_decode(cd_b64)
    client_data = json.loads(cdj)
    if not isinstance(client_data, dict):
        raise ValueError("clientDataJSON must be a JSON object")
    return ParsedToken(
        raw=token,
        header=header,
        payload=payload,
        signing_input=f"{h_b64}.{p_b64}".encode("ascii"),
        authenticator_data=b64u_decode(ad_b64),
        client_data_json=cdj,
        client_data=client_data,
        signature_der=b64u_decode(sig_b64),
    )


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #


@dataclass
class Expected:
    """Facts the verifier knows independently of the signed payload."""

    repository: str | None = None
    head_sha: str | None = None
    pr: int | None = None
    commit_time: int | None = None  # unix seconds; defaults to "now"


@dataclass
class SignatureResult:
    ok: bool
    reviewer: str | None
    kid: str | None
    errors: list[str]
    payload: dict[str, Any]
    sign_count: int | None = None
    user_verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reviewer": self.reviewer,
            "kid": self.kid,
            "errors": self.errors,
            "payload": self.payload,
            "sign_count": self.sign_count,
            "user_verified": self.user_verified,
        }


def verify_token(
    token: str,
    keys: dict[str, TrustedKey],
    policy: Policy,
    expected: Expected,
) -> SignatureResult:
    errors: list[str] = []
    try:
        t = parse_token(token)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        return SignatureResult(False, None, None, [f"malformed token: {exc}"], {})

    kid = t.header.get("kid")
    key = keys.get(kid) if isinstance(kid, str) else None
    result = SignatureResult(False, key.reviewer if key else None, kid, errors, t.payload)

    if t.header.get("alg") != "ES256":
        errors.append(f"unsupported alg {t.header.get('alg')!r}")
    if t.header.get("typ") != TOKEN_TYP:
        errors.append(f"unexpected typ {t.header.get('typ')!r}")
    if key is None:
        errors.append(f"key {kid!r} is not in the trusted key list")
        return result

    # --- WebAuthn client data ------------------------------------------------
    cd = t.client_data
    want_challenge = b64u_encode(hashlib.sha256(t.signing_input).digest())
    if cd.get("type") != "webauthn.get":
        errors.append(f"clientData.type is {cd.get('type')!r}, expected 'webauthn.get'")
    if cd.get("challenge") != want_challenge:
        errors.append("clientData.challenge does not match header/payload")
    if cd.get("origin") not in key.origins:
        errors.append(f"origin {cd.get('origin')!r} is not allowed for this key")
    if cd.get("crossOrigin") is True and cd.get("topOrigin") not in policy.allowed_top_origins:
        errors.append(
            f"cross-origin assertion (framed by {cd.get('topOrigin')!r}) is not allowed; "
            "add it to policy allowed_top_origins"
        )

    # --- Authenticator data ---------------------------------------------------
    ad = t.authenticator_data
    if len(ad) < 37:
        errors.append("authenticatorData too short")
    else:
        if ad[:32] != hashlib.sha256(key.rp_id.encode()).digest():
            errors.append(f"rpIdHash does not match rp_id {key.rp_id!r}")
        flags = ad[32]
        result.sign_count = int.from_bytes(ad[33:37], "big")
        result.user_verified = bool(flags & FLAG_UV)
        if not flags & FLAG_UP:
            errors.append("user-presence flag not set (no physical touch)")
        if policy.require_user_verification and not flags & FLAG_UV:
            errors.append("user-verification (PIN) required by policy but not performed")

    # --- Signature --------------------------------------------------------------
    try:
        r, s = p256.der_to_rs(t.signature_der)
        signed = ad + hashlib.sha256(t.client_data_json).digest()
        if not p256.verify(key.point, signed, r, s):
            errors.append("signature is invalid")
    except ValueError as exc:
        errors.append(f"malformed signature: {exc}")

    # --- Payload semantics ------------------------------------------------------
    p = t.payload
    if p.get("aud") != policy.audience:
        errors.append(f"aud {p.get('aud')!r} != {policy.audience!r}")
    if p.get("decision") != "approve":
        errors.append(f"decision is {p.get('decision')!r}, expected 'approve'")
    repo = expected.repository or policy.repository
    if repo and str(p.get("repo", "")).lower() != repo.lower():
        errors.append(f"repo {p.get('repo')!r} != {repo!r}")
    if expected.pr is not None and p.get("pr") != expected.pr:
        errors.append(f"pr {p.get('pr')!r} != {expected.pr}")
    if expected.head_sha is not None:
        if str(p.get("head_sha", "")).lower() != expected.head_sha.lower():
            errors.append(f"head_sha {p.get('head_sha')!r} != {expected.head_sha}")
    elif policy.binding != "none":
        errors.append("no expected head SHA to bind the signature to")
    iat = p.get("iat")
    ref_time = expected.commit_time if expected.commit_time is not None else int(time.time())
    if not isinstance(iat, int):
        errors.append("iat missing")
    else:
        if iat > ref_time + policy.clock_skew_seconds:
            errors.append("signature issued after the commit / in the future")
        if policy.max_age_seconds is not None and ref_time - iat > policy.max_age_seconds:
            errors.append(f"signature older than {policy.max_age_seconds}s at commit time")

    result.ok = not errors
    return result


@dataclass
class MessageResult:
    ok: bool
    signatures: list[SignatureResult]
    reviewers: list[str]
    errors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reviewers": self.reviewers,
            "errors": self.errors,
            "signatures": [s.to_dict() for s in self.signatures],
        }


def verify_message(
    message: str,
    keys: dict[str, TrustedKey],
    policy: Policy,
    expected: Expected,
) -> MessageResult:
    tokens = extract_trailers(message, SIGNATURE_TRAILER)
    sigs = [verify_token(tok, keys, policy, expected) for tok in tokens]
    # Count distinct *reviewers*: one person with two YubiKeys counts once.
    reviewers = sorted({s.reviewer for s in sigs if s.ok and s.reviewer})
    errors: list[str] = []
    if not tokens:
        errors.append(f"no {SIGNATURE_TRAILER} trailer found")
    if len(reviewers) < policy.min_signatures:
        errors.append(
            f"{len(reviewers)} valid reviewer signature(s), policy requires {policy.min_signatures}"
        )
    return MessageResult(not errors, sigs, reviewers, errors)


# --------------------------------------------------------------------------- #
# Path matching
# --------------------------------------------------------------------------- #


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("".join(out) + r"\Z", re.DOTALL)  # names may contain newlines


def matches_any(path: str, patterns: Iterable[str]) -> bool:
    return any(_glob_to_regex(p).match(path) for p in patterns)
