# Review signature format v1 (`review+webauthn`)

## Trailers

A merge commit message carries one pair of trailers per reviewer:

```
Review-Public-Key: <compact JSON JWK incl. "kid">     (informational, for audit/export)
Review-Signature: <token>                             (verified)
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
