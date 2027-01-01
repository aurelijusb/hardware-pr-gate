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
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

from . import mldsa, p256

SIGNATURE_TRAILER = "Review-Signature"
PQ_TRAILER = "Review-Signature-PQ"
PQ_ALG = "ML-DSA-65"
PQ_CONTEXT = b"hardware-pr-gate/v1"
PUBLIC_KEY_TRAILER = "Review-Public-Key"
TOKEN_TYP = "review+webauthn"

STATEMENT_TRAILER = "Statement-Signature"
STATEMENT_PQ_TRAILER = "Statement-Signature-PQ"
STATEMENT_TYP = "statement+webauthn"
STATEMENT_AUDIENCE = "yubikey-statement"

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
    pq_kid: str | None = None
    pq_pub: bytes | None = field(repr=False, default=None)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TrustedKey":
        jwk = d["jwk"]
        kid = jwk_thumbprint(jwk)
        if d.get("kid") and d["kid"] != kid:
            raise GateError(f"trusted key {d.get('reviewer')!r}: kid does not match JWK thumbprint")
        if not d.get("rp_id") or not d.get("origins"):
            raise GateError(f"trusted key {kid}: rp_id and origins are required")
        pq_kid = pq_pub = None
        if d.get("pq") is not None:
            pq_kid, pq_pub = _load_pq_key(kid, d["pq"])
        return cls(
            kid=kid,
            reviewer=d.get("reviewer") or kid,
            jwk=jwk,
            rp_id=d["rp_id"],
            origins=list(d["origins"]),
            point=jwk_to_point(jwk),
            pq_kid=pq_kid,
            pq_pub=pq_pub,
        )


def _load_pq_key(kid: str, pq: Any) -> tuple[str, bytes]:
    if not isinstance(pq, dict) or pq.get("alg") != PQ_ALG:
        raise GateError(f"trusted key {kid}: pq.alg must be {PQ_ALG!r}")
    try:
        pub = b64u_decode(pq.get("pub") or "")
    except (TypeError, ValueError) as exc:
        raise GateError(f"trusted key {kid}: pq.pub is not base64url") from exc
    if len(pub) != mldsa.PUBLIC_KEY_LEN:
        raise GateError(f"trusted key {kid}: pq.pub must be {mldsa.PUBLIC_KEY_LEN} bytes")
    pq_kid = b64u_encode(hashlib.sha256(pub).digest())
    if pq.get("kid") != pq_kid:
        raise GateError(f"trusted key {kid}: pq.kid does not match pq.pub")
    return pq_kid, pub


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
    # Changes here need touch + PIN, or also an ML-DSA-65 signature. Both lists
    # imply "protected", and pq_required_paths implies the PIN too.
    uv_required_paths: list[str] = field(default_factory=list)
    pq_required_paths: list[str] = field(default_factory=list)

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
        for name in ("protected_paths", "uv_required_paths", "pq_required_paths"):
            paths = getattr(p, name)
            if not isinstance(paths, list) or not all(isinstance(x, str) for x in paths):
                raise GateError(f"{name} must be a list of strings")
        return p

    def protected(self, files: Iterable[str]) -> list[str]:
        """The changed files that need a signature at all."""
        return [f for f in files if matches_any(f, [*self.protected_paths, *self.uv_required_paths, *self.pq_required_paths])]

    def for_files(self, files: Iterable[str]) -> tuple["Policy", bool]:
        """(policy with the PIN rule these files need, ML-DSA required).

        Only the changed files decide; nothing in a signature can lower it.
        """
        files = list(files)
        pq = any(matches_any(f, self.pq_required_paths) for f in files)
        uv = self.require_user_verification or pq or any(matches_any(f, self.uv_required_paths) for f in files)
        return replace(self, require_user_verification=uv), pq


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
    pq_verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reviewer": self.reviewer,
            "kid": self.kid,
            "errors": self.errors,
            "payload": self.payload,
            "sign_count": self.sign_count,
            "user_verified": self.user_verified,
            "pq_verified": self.pq_verified,
        }


def _verify_assertion(token: str, keys: dict[str, TrustedKey], policy: Policy, typ: str) -> SignatureResult:
    """Everything except the payload's meaning: trusted key, origin, touch, signature.

    ``ok`` is left False; the caller sets it after checking the payload.
    """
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
    if t.header.get("typ") != typ:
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
    return result


def _check_age(iat: Any, ref_time: int, max_age: int | None, skew: int) -> list[str]:
    if not isinstance(iat, int) or isinstance(iat, bool):
        return ["iat missing"]
    errors = []
    if iat > ref_time + skew:
        errors.append("signature issued after the commit / in the future")
    if max_age is not None and ref_time - iat > max_age:
        errors.append(f"signature older than {max_age}s")
    return errors


def verify_token(
    token: str,
    keys: dict[str, TrustedKey],
    policy: Policy,
    expected: Expected,
) -> SignatureResult:
    result = _verify_assertion(token, keys, policy, TOKEN_TYP)
    errors, p = result.errors, result.payload
    if result.reviewer is None:  # malformed or untrusted: nothing more to say
        return result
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
    ref_time = expected.commit_time if expected.commit_time is not None else int(time.time())
    errors.extend(_check_age(p.get("iat"), ref_time, policy.max_age_seconds, policy.clock_skew_seconds))

    result.ok = not errors
    return result


def normalize_text(text: str) -> str:
    """Survive copy/paste: LF line ends, no surrounding whitespace."""
    return text.replace("\r\n", "\n").replace("\r", "\n").strip(" \t\n")


def verify_statement(
    message: str,
    keys: dict[str, TrustedKey],
    policy: Policy,
    expected_text: str | None = None,
    max_age_seconds: int | None = 3600,
    now: int | None = None,
    require_pq: bool = False,
) -> SignatureResult:
    """Verify a signed decision about free text (sign app, "Text" tab).

    The signed text is inside the token; the copy above the trailer is only for
    humans. Rely on ``payload["text"]`` and ``payload["decision"]``, or pass
    ``expected_text``. ``ok`` means "a trusted person signed exactly this
    payload": a signed "reject" is ok too, so callers must check the decision.
    """
    tokens = extract_trailers(message, STATEMENT_TRAILER)
    if len(tokens) != 1:
        return SignatureResult(False, None, None, [f"expected one {STATEMENT_TRAILER} line, found {len(tokens)}"], {})
    result = _verify_assertion(tokens[0], keys, policy, STATEMENT_TYP)
    if result.reviewer is None:
        return result
    errors, p = result.errors, result.payload
    if p.get("aud") != STATEMENT_AUDIENCE:
        errors.append(f"aud {p.get('aud')!r} != {STATEMENT_AUDIENCE!r}")
    if p.get("decision") not in ("approve", "reject"):
        errors.append(f"decision is {p.get('decision')!r}, expected 'approve' or 'reject'")
    if not isinstance(p.get("text"), str) or not p["text"]:
        errors.append("signed text missing")
    elif expected_text is not None and p["text"] != normalize_text(expected_text):
        errors.append("signed text differs from the expected text")
    errors.extend(_check_age(p.get("iat"), int(time.time()) if now is None else now, max_age_seconds, policy.clock_skew_seconds))
    pq = extract_trailers(message, STATEMENT_PQ_TRAILER)
    errors.extend(_verify_pq(pq, tokens, [result], keys, require_pq, STATEMENT_PQ_TRAILER))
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


def _verify_pq(
    trailers: list[str], tokens: list[str], sigs: list[SignatureResult], keys: dict[str, TrustedKey], required: bool,
    name: str = PQ_TRAILER,
) -> list[str]:
    """Check each ML-DSA-65 signature over the ES256 token of the same key entry.

    The public key comes only from the trusted entry that the ES256 signature
    names, so signatures of two different entries never add up to one approval.
    A signature that is present is always checked, also when not required.
    Returns errors that belong to no single ES256 signature.
    """
    by_kid: dict[str, list[str]] = {}
    errors = []
    for value in trailers:
        pq_kid, _, sig = value.partition(".")
        by_kid.setdefault(pq_kid, []).append(sig)
    for token, s in zip(tokens, sigs):
        key = keys.get(s.kid) if isinstance(s.kid, str) else None
        found = by_kid.pop(key.pq_kid, []) if key and key.pq_kid else []
        if key is None:
            continue  # untrusted: already an error
        problem = None
        if len(found) > 1:
            problem = f"more than one {name} for this key"
        elif found:
            try:
                s.pq_verified = mldsa.verify(key.pq_pub or b"", token.encode(), b64u_decode(found[0]), PQ_CONTEXT)
            except ValueError:
                pass
            if not s.pq_verified:
                problem = f"{PQ_ALG} signature is invalid"
        elif required:
            problem = f"{PQ_ALG} signature required by policy but " + (
                "missing" if key.pq_kid else "this key has no pq entry in the trusted key list")
        if problem:
            s.errors.append(problem)
            s.ok = False
    for pq_kid in by_kid:
        errors.append(f"{name} {pq_kid[:12]!r} does not belong to a trusted key that signed this message")
    return errors


def verify_message(
    message: str,
    keys: dict[str, TrustedKey],
    policy: Policy,
    expected: Expected,
    require_pq: bool = False,
) -> MessageResult:
    tokens = extract_trailers(message, SIGNATURE_TRAILER)
    sigs = [verify_token(tok, keys, policy, expected) for tok in tokens]
    pq_errors = _verify_pq(extract_trailers(message, PQ_TRAILER), tokens, sigs, keys, require_pq)
    # Count distinct *reviewers*: one person with two YubiKeys counts once.
    reviewers = sorted({s.reviewer for s in sigs if s.ok and s.reviewer})
    errors: list[str] = pq_errors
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
