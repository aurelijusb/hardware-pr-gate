# Threat model

Goal: a high-risk change cannot reach production unless at least N trusted
humans physically approved that exact PR head with a hardware key. The goal is
not to prevent every attack, but to make attacks **slow, noisy and auditable**.

| Attacker | Outcome |
| --- | --- |
| AI agent / bot with push rights | Can write code and open PRs, but cannot produce a touch-flagged signature. The gate fails. |
| Stolen GitHub token / CI secret | Same as above. A direct push to `main` fails (`binding: merge-parent`); an evil merge fails (`verify_merge_tree`). |
| PR that edits `trusted-keys.json` to add its own key | Trust config is read from the merge's first parent, so the new key is not trusted yet. The change itself must be approved by already-trusted keys (keep `.yubikey-pr-gate/**` protected). |
| Replay of an old approval | Bound to `repo`, `pr` and `head_sha`. A new push to the PR changes the head, so the reviewer must sign again. `max_age_seconds` limits how long a signature stays valid. |
| Malicious page asks the user to sign | The credential is scoped to the register page's RP ID, so other origins cannot use it. The page shows repo/PR/SHA before the touch, and results go only to the same window, never `window.opener`. |
| Compromised reviewer PC (malware) | Malware can show one thing and get another signed, but every signature still needs a physical touch. Each touch signs one PR head, leaves an audit trail in git history, and increments the key's sign counter. Use `min_signatures: 2` and the PIN (`require_user_verification`) for the highest-risk paths. |
| Compromised register page host | Can trick users into signing arbitrary PR approvals (still one touch each). Host it on a separately secured origin, or self-host and pin the build. |
| Compromised gate (CI config) | Out of scope for the signature itself. Protect CI config paths, or run the gate outside the repo's control (the Lambda example bundles its own trust config). |
| Attacker who can forge P-256 signatures | Forges touch-only approvals, including the PIN flag. Blocked on `pq_required_paths`, where an ML-DSA-65 signature by the same key is needed too. |
| Attacker who breaks ML-DSA, or steals the PRF output once | Still needs the ES256 signature from the security key. |
| Stolen YubiKey | Can approve touch-only paths. `uv_required_paths` and `pq_required_paths` need the PIN. |
| Script on another page of the register page's host (XSS, third-party script) | It can ask for the credential and the PRF secret like the sign page does; the person sees only the browser's prompt. Allow no inline or third-party scripts anywhere on that host, or use a dedicated host. |
| Link to the sign page with a prepared request | Shows the request but never asks for the key by itself. Only the extension can start that, once, for a request it made after a real click on GitHub. |

## Known limitations

* **The ML-DSA key is hardware-derived, not hardware-held.** It exists in the sign
  page's memory while signing. A compromised sign page can steal it, but not the
  ES256 key. If that happens, change the label in `tools/pq/pq.js` and register again.
* **One click on GitHub** opens the key prompt (options page, on by default). The
  browser's prompt does not name the pull request; the side panel next to it does.

* **Sign counter** is reported but not enforced, because the verifier is stateless.
  A Lambda with a DynamoDB table could enforce it to detect cloned authenticators.
* **No attestation**: registration uses `attestation: "none"`, so the gate trusts
  whoever adds the entry to `trusted-keys.json` (via a reviewed PR) to have used
  real hardware. Enterprise attestation could be added for YubiKey-only enforcement.
* **Squash/rebase merges** lose the PR head commit. Use `binding: expected` with
  the head SHA from the GitHub API (as in the Lambda example).
* The GitHub DOM integration of the extension is best effort. The clipboard
  fallback is the reliable path.
