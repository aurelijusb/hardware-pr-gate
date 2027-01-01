# Review signature format v1 (`review+webauthn`)

## Trailers

A merge commit message carries these trailers per reviewer:

```
Review-Public-Key: <compact JSON JWK incl. "kid">     (informational, for audit/export)
Review-Signature: <token>                             (verified)
Review-Signature-PQ: <pq_kid>.<signature>             (verified; keys registered with a PIN)
```

Verifiers MUST NOT trust `Review-Public-Key`; keys are looked up by `kid` in the
verifier's trusted key list. Line breaks inside a value (indented continuation
lines) and whitespace are ignored.

## Token

```
token = B64U(header) "." B64U(payload) "." B64U(authenticatorData) "." B64U(clientDataJSON) "." B64U(signature)
```

`B64U` is unpadded base64url. The first two segments are the same as in a JWS. A
plain JWS signature is impossible with WebAuthn, because authenticators never sign
caller-chosen bytes directly. The WebAuthn assertion is therefore carried
alongside them.

### header

```json
{"alg":"ES256","typ":"review+webauthn","kid":"<RFC 7638 SHA-256 thumbprint of the P-256 JWK>"}
```

Keys with an ML-DSA-65 key add `"pq_kid"` to the header. `alg` stays `ES256`, so
older verifiers still accept the first trailer. Verifiers take the algorithm and
the public key only from the trusted key entry, never from the header.

### payload

```json
{
  "iss": "https://aurelijus.banelis.lt",      // origin of the signing page
  "sub": "aurelijusbanelis",                  // reviewer name from registration
  "aud": "yubikey-pr-gate",
  "iat": 1796730402,                          // unix seconds at signing
  "decision": "approve",
  "repo": "owner/name",
  "pr": 4791,
  "head_sha": "b0b92c0551e6c45244adef2d17ded952746f087c"
}
```

### WebAuthn binding

* `challenge = SHA-256( ASCII( B64U(header) "." B64U(payload) ) )`
* `clientDataJSON.challenge == B64U(challenge)`, `type == "webauthn.get"`,
  `origin` ∈ key's `origins`, and `crossOrigin` is not `true`.
* `authenticatorData[0:32] == SHA-256(rp_id)`, flags bit 0 (UP) is set, and bit 2
  (UV) is set if the policy requires it.
* `signature` = DER ECDSA P-256/SHA-256 over
  `authenticatorData || SHA-256(clientDataJSON)`.

## Trusted key entry

Exported by the register page and the extension:

```json
{
  "reviewer": "aurelijusbanelis",
  "kid": "LZC2Qx_ARAOCG8fXKJhicElgrrep_dHAd1bPY2PkebY",
  "jwk": {"crv":"P-256","kty":"EC","x":"…","y":"…"},
  "rp_id": "aurelijus.banelis.lt",
  "origins": ["https://aurelijus.banelis.lt"],
  "credential_id": "…",
  "added": "2026-12-10"
}
```

`kid` is recomputed from `jwk` and must match. `reviewer` is the identity that
counts toward `min_signatures`, so two keys of one person count once.

Keys registered with "Require PIN" also have:

```json
{
  "uv": "required",
  "pq": {"alg": "ML-DSA-65", "kid": "<B64U(SHA-256(pub))>", "pub": "<B64U, 1952 bytes>"}
}
```

`uv` only tells the signing pages to ask for the PIN. What is enforced is the
policy (`require_user_verification`, `uv_required_paths`, `pq_required_paths`).
`pq.kid` is recomputed from `pq.pub` and must match.

## Post-quantum signature (`Review-Signature-PQ`)

```
label     = "hardware-pr-gate/ml-dsa-65/v1"
prf       = WebAuthn PRF result for eval.first = label      (32 bytes, secret)
seed      = HKDF-SHA-256(ikm=prf, salt=empty, info=label, length=32)
key       = ML-DSA-65.KeyGen(seed)                          (FIPS 204)
signature = ML-DSA-65.Sign(key, M=ASCII(token), ctx="hardware-pr-gate/v1")
pq_kid    = B64U(SHA-256(public key))
trailer   = pq_kid "." B64U(signature)
```

It signs the whole five-part ES256 token, including the PIN flag. Rules:

* Both signatures must come from the same trusted entry.
* A PQ trailer that is present must be valid, even where the policy does not
  require one. A duplicate, or one that matches no signing key, fails.
* Where `pq_required_paths` matches, a missing trailer fails and the PIN flag must
  be set.

One assertion gives both the ES256 signature and the PRF result, so there is one
PIN entry and one touch. The authenticator's reply, `authenticatorData`, then
contains the PRF output encrypted for that browser session, and it is published in
the token. The session key comes from an ECDH exchange whose public keys are not
in the token.

## Binding to the code

`binding: merge-parent` requires the verified commit to have exactly two parents,
with `payload.head_sha == parent[1]`. With `verify_merge_tree`, the commit tree
must also equal `git merge-tree --write-tree parent[0] parent[1]`. Together these
mean the content that landed is exactly "base + the reviewed head".

## Signed text (`statement+webauthn`)

Same token and WebAuthn binding, in a `Statement-Signature:` line. The header
`typ` is `statement+webauthn` and the payload replaces the PR fields:

```json
{"iss": "https://aurelijus.banelis.lt", "sub": "aurelijusb", "iat": 1796730402,
 "aud": "yubikey-statement", "decision": "approve", "text": "Routine #7: deploy?"}
```

`decision` is `approve` or `reject`. `text` has LF line ends and no surrounding
whitespace. Any copy of the text outside the token is not verified. `typ` and
`aud` differ from PR approvals, so neither kind is accepted as the other.
Messages with more than one `Statement-Signature:` line are rejected.

Keys with an ML-DSA-65 key add `Statement-Signature-PQ: <pq_kid>.<signature>`,
made and checked like `Review-Signature-PQ`, over the statement token. If the
browser returns no PRF result, the sign app still gives the ES256 signature and
says that the other one is missing. `verify-statement --require-pq` rejects that.
