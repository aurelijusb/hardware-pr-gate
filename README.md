# Hardware PR Gate

**Hardware-backed human approval for pull requests, stored in plain git.**

Let AI (or anyone) do the heavy lifting on code, while high-risk changes still
need proof that *a human physically touched a security key* to approve that
exact PR head. The proof is a signature in the **merge commit message**, so
it travels with the repository and can be checked by any CI system, an AWS Lambda
or a laptop, with no extra service and no GitHub-specific storage.

```
Merge pull request #4791 from feature/CPT-5028-remove-live-test-sam

CPT-5028 [2/2] Remove the SAM live test

Review-Public-Key: {"crv":"P-256","kty":"EC","x":"BBwD…","y":"21zS…","kid":"LZC2Qx_ARAOC…"}
Review-Signature: eyJhbGciOiJFUzI1NiIs….eyJpc3MiOi….SZYXxsfaR….eyJ0eXBlIjoid2ViYXV0aG4uZ2V0Ii….MEUCIQD…
```

Why not GitHub's native commit signing? It allows **one** signature per commit, made
by the committer. Here any number of reviewers can co-sign, and each signature is
bound to the reviewed PR head SHA.

## How it works

```
 GitHub PR page                      HTTPS register/sign page                YubiKey
 ┌──────────────────┐  sign request  ┌────────────────────────────┐ WebAuthn ┌────────┐
 │ Chrome extension │ ─────────────▶ │ shows repo / PR / head SHA │ ───────▶ │ touch! │
 │ "🔑 Sign review"  │ ◀───────────── │ navigator.credentials.get  │ ◀─────── │ ES256  │
 └──────────────────┘   trailers     └────────────────────────────┘          └────────┘
          │ appends Review-* trailers to "Merge pull request" message
          ▼
 merge commit on main ──▶ CircleCI / GitHub Actions / Lambda: `yubikey-pr-gate gate`
                          ✔ trusted key  ✔ touch flag  ✔ origin + RP ID  ✔ head SHA == merge parent #2
                          ✔ not expired  ✔ merge tree untouched  ✔ N distinct reviewers
```

1. **Register** (once per key): open the register page, e.g.
   <https://aurelijus.banelis.lt/tools/yubikey-pr-register/>, and touch the key.
   The page exports a trusted-key entry (JWK + RFC 7638 `kid`) that the extension
   stores, and that you add to `trusted-keys.json`.
2. **Sign**: in GitHub's "Confirm merge" dialog, click **🔑 Sign with YubiKey**.
   Chrome's side panel shows what you approve (repo, PR, head SHA) and asks for
   the key right away; you touch it, and the extension fills "Extended
   description" with the trailers. If the side panel can't open, a small popup
   window is used instead. To get a second confirming click in the panel, switch
   off "Ask for the hardware key right after the click" on the options page.
3. **Verify**: the gate checks every first-parent commit on `main` that changes a
   protected path (`infra/**`, CI config, the trust config itself …) before deploy.

### PIN and post-quantum signature

Tick **Require PIN** when registering a key and every approval by it needs the
PIN as well as a touch, and carries a second signature, ML-DSA-65 (FIPS 204), in
`Review-Signature-PQ`. An attacker then has to break both P-256 and ML-DSA. The
ML-DSA key is derived from a secret that only that security key produces
(WebAuthn PRF, which always needs the PIN), so a touch-only key has ES256 only.
The YubiKey needs firmware 5.2 or later. Keys registered earlier keep working
as they are; to get the second signature, register the key again.

The policy decides what is required, by changed path:

| Policy field | Needed when a changed file matches |
| --- | --- |
| `protected_paths` | touch |
| `uv_required_paths` | touch + PIN |
| `pq_required_paths` | touch + PIN + ML-DSA-65 |

Both new lists are empty by default. Set them only after the verifier that knows
them is on `main` and the re-registered keys are in `trusted-keys.json`: an older
verifier rejects the unknown policy fields.

The WebAuthn RP ID is the register page's host. Browsers only let that origin
use the credential, which is why the extension delegates signing to the HTTPS page
instead of calling WebAuthn itself.

## Repository layout

| Path | What |
| --- | --- |
| `verifier/yubikey_pr_gate/` | Python ≥ 3.10 verifier + CLI. **No dependencies** (pure-Python P-256 and ML-DSA-65 verification). |
| `register-page/index.html` | Static register/sign page (single file). Host it on your HTTPS origin; `print-csp.py` prints its security headers. |
| `sign-app/` | Phone web app (NFC or USB): sign a PR or free text without the extension, copy the result anywhere, and verify signatures. |
| `extension/` | Chrome MV3 extension sources, `build.py` (bakes in a deployment config), `publish.py` (Web Store API v2). |
| `tools/pq/` | Source and build of the ML-DSA-65 script inlined in both pages. |
| `store/` | Chrome Web Store listing texts, screenshots, icon generator. |
| `config/aurelijus.banelis.lt.json` | Example deployment config. |
| `examples/` | Repo config, CircleCI, GitHub Actions, AWS Lambda, runnable `demo.sh`. |
| `docs/FORMAT.md`, `docs/THREAT-MODEL.md` | Token specification and security notes. |
| `tests/` | Unit tests, git integration tests, and a headless-Chrome end-to-end test. |

## Quick start

### Try the verifier (no YubiKey needed)

```sh
./examples/demo.sh                     # throw-away repo: signed merge passes, unsigned fails
python3 -m unittest discover -s tests  # unit and git tests
python3 tests/e2e_browser.py           # real page + Chrome virtual authenticator + verifier
python3 tests/e2e_sign_app.py          # phone web app + virtual NFC key + verifier
xvfb-run -a python3 tests/e2e_side_panel.py  # several PRs in Chrome's real side panel
python3 tests/e2e_extension.py         # built extension + page + mock PR page + verifier
```

### Chrome Web Store (Unlisted)

The extension can be published as an **Unlisted** Chrome Web Store item, for
one-click install and automatic updates. Bumping `extension/version.txt` in a
YubiKey-signed merge uploads and submits a new version through
`.github/workflows/publish-extension.yml`. The one-time setup, store texts,
screenshots and privacy policy are in [store/README.md](store/README.md).

### Build the extension

```sh
python3 extension/build.py config/aurelijus.banelis.lt.json
# -> dist/aurelijus.banelis.lt/       chrome://extensions → Developer mode → Load unpacked
# -> dist/aurelijus.banelis.lt.zip    Chrome Web Store upload, or host it next to the page
```

Installed from the store it is
[Hardware PR Gate](https://chromewebstore.google.com/detail/hardware-pr-gate/mfplfaeilkomjdokemnkkgmdbchohbek),
which is what the register page links to. To move keys to another browser, use
**Export configuration** and **Import configuration…** on its options page.

To run everything on your own domain, see [Build your own](#build-your-own).

### Sign from a phone, or outside GitHub

`sign-app/` is a static page for places without the extension, such as the
GitHub Android app or a chat with an AI agent. Hosted next to the register page
(same host, so the same keys work):
<https://aurelijus.banelis.lt/tools/yubikey-sign/>.

- **Keys:** paste an entry from `trusted-keys.json`, or register a new key.
- **Pull request:** produces the same `Review-*` trailers as the extension.
  Prefill with `#pr=<url-encoded PR link>&head=<head sha>`.
- **Text:** signs "approve" or "reject" plus the exact text. Prefill with
  `#text=<url-encoded text>`. Put a unique request id in the text: a signature
  can be copied, and the id is what ties it to one request.
- **Verify:** paste a merge commit message or signed text. It is checked on the
  device against the entries under Keys, and the page shows what was signed. It
  does not know your `policy.json` or the pull request: compare the details
  yourself. The gate stays the check that counts.

Check a signed text where the decision is used. Exit code 0 means a trusted key
approved exactly this text within `--max-age` seconds (default 3600). Add
`--require-pq` to also demand the ML-DSA-65 signature of a key with a PIN:

```sh
yubikey-pr-gate --keys trusted-keys.json --policy policy.json \
  verify-statement --text-file request.txt signed.txt
```

An agent must run the verifier: reading the pasted text proves nothing. Keep
`trusted-keys.json` and the verifier where the agent can't change them.

### Protect a repository

Adoption is two PRs, because the gate reads trust from the parent of each merge:

1. **Trust PR:** copy `examples/repo-config/.yubikey-pr-gate/` into the
   repository, put the exported key entries in `trusted-keys.json`, set
   `repository` and `protected_paths` in `policy.json`, and merge.
2. **Gate PR:** add the job from `examples/github-actions/yubikey-pr-gate.yml`
   (or `examples/circleci/config.yml`) and make deploy jobs depend on it. This
   merge touches CI config, so it must already carry your YubiKey signature,
   which also makes it the first real end-to-end check.

Merge with **"Create a merge commit"** (default `binding: merge-parent`). For
squash merges, use `binding: expected` and pass `--expected-head-sha` from the
GitHub API.

```sh
pip install "git+https://github.com/aurelijusb/hardware-pr-gate@<reviewed-sha>"
yubikey-pr-gate gate --since-adoption           # CI gate: all history since the trust config was added
yubikey-pr-gate gate  "$LAST_DEPLOYED..HEAD"   # or an explicit range
yubikey-pr-gate verify-commit HEAD             # one merge commit
yubikey-pr-gate inspect < message.txt          # decode trailers for humans
yubikey-pr-gate --config-source file --keys k.json --policy p.json verify-message --head-sha <sha> msg.txt
```

By default (`--config-source git`) the trusted keys and policy are read from the
**first parent** of each verified merge. A PR that adds its own key to
`trusted-keys.json` cannot use that key to approve itself.

### Policy (`.yubikey-pr-gate/policy.json`)

| Key | Default | Meaning |
| --- | --- | --- |
| `protected_paths` | `["**"]` | Globs (`*`, `**`, `?`) that require approval. Include the trust config and CI files. |
| `min_signatures` | `1` | Distinct *reviewers* (not keys) required. |
| `require_user_verification` | `false` | Require the PIN/UV flag, not only touch, for every protected path. |
| `uv_required_paths` | `[]` | Globs that need touch + PIN. |
| `pq_required_paths` | `[]` | Globs that need touch + PIN + ML-DSA-65. |
| `max_age_seconds` | 14 days | Max time between signing and the merge commit. |
| `binding` | `merge-parent` | `merge-parent` / `expected` / `none` (tests only). |
| `verify_merge_tree` | `true` | Reject merges whose tree ≠ clean merge of parents (git ≥ 2.38). |
| `repository` | – | `owner/name` the signatures must name (else from CI env / `--repo`). |
| `audience` | `yubikey-pr-gate` | Must equal the token `aud`. |
| `allowed_top_origins` | `[]` | Accept signatures made in the sign page framed by these top-level origins (the extension's side panel: `chrome-extension://<id>`). |

## Build your own

Everything here can run on your own domain, with your own extension and keys.
You can point an AI agent at this section. For example:

> Read https://github.com/aurelijusb/hardware-pr-gate, section "Build your own".
> Set it up for `https://example.com/tools/pr-sign/` and my repository
> `me/my-app`. Run the checks at the end and stop where a human is needed.

**You need:** a static HTTPS host where you control response headers, Chrome 116
or later, Python 3.10 or later, and a FIDO2 security key (tested with YubiKey;
ML-DSA-65 needs firmware 5.2 or later and a PIN).

**Choose the URL first.** The host becomes the WebAuthn RP ID, and keys work only
there. Changing it later means registering every key again. Any script on that
host can ask for the same credentials, so use a host without third-party or
inline scripts, or a dedicated one.

### 1. Start a repository without this one's history

The signatures in this history name this repository and its owner's keys, so they
would fail in yours.

```sh
git clone https://github.com/aurelijusb/hardware-pr-gate my-pr-gate && cd my-pr-gate
rm -rf .git && git init -b main
```

### 2. Replace what belongs to this deployment

| File | Change |
| --- | --- |
| `config/<your host>.json` | New file, see step 3. Keep `config/aurelijus.banelis.lt.json`: the tests use it. |
| `.yubikey-pr-gate/trusted-keys.json` | **Remove the keys of this repository's owner** and add yours (step 5). Otherwise the owner can approve your changes. |
| `.yubikey-pr-gate/policy.json` | `repository` and `allowed_top_origins` (step 3). |
| `.github/workflows/yubikey-pr-gate.yml` | Remove `BASELINE` and run `gate --since-adoption`. |
| `.github/workflows/publish-extension.yml` | Your config name and `dist/<your host>-store.zip`, or delete the file if you don't use the Web Store. |
| `register-page/index.html` | The Web Store link and the source link. |
| `register-page/privacy.html` | Date and contact link. |
| `store/` | Listing texts and screenshots, only for the Web Store. |

The names `yubikey-pr-gate` (audience, folder, command) can stay. The audience
must be the same in the config and the policy; the sign app has it in its code.

### 3. Configure and build the extension

The `manifestKey` gives the unpacked extension a fixed ID, which the sign page
needs to know. Only the public half is used, so the private key can be thrown away:

```sh
openssl genrsa 2048 2>/dev/null | openssl rsa -pubout -outform DER 2>/dev/null | base64 | tr -d '\n'
```

```json
{
  "name": "My PR Gate",
  "registerUrl": "https://example.com/tools/pr-sign/",
  "audience": "yubikey-pr-gate",
  "userVerification": "discouraged",
  "githubOrigins": ["https://github.com"],
  "githubApi": "https://api.github.com",
  "manifestKey": "<output of the command above>"
}
```

```sh
python3 extension/build.py config/example.com.json    # prints the extension id
```

Put `chrome-extension://<that id>` into `allowed_top_origins` in `policy.json`.
The Web Store assigns a second ID at the first upload; add that one too.

### 4. Host the sign page

Upload `register-page/index.html` and `privacy.html` to the `registerUrl`, and
optionally `sign-app/` next to it on the same host. Serve them with these headers:

```sh
python3 register-page/print-csp.py --netlify '/tools/pr-sign/' \
  --frame-ancestors chrome-extension://<id>              # one or more ids
python3 register-page/print-csp.py --netlify '/tools/pr-sign-app/' --page sign-app/index.html
```

`--netlify` prints a Netlify `_headers` block; without it you get plain headers
for any server. The CSP contains hashes of the inline scripts, so run this again
after every change to a page. `frame-ancestors` lets only your extension frame
the page; other sites could trick a reviewer into touching the key.

### 5. Register a key and trust it *(a human with the security key)*

Load `dist/<your host>/` in `chrome://extensions` (Developer mode → **Load
unpacked**), open the `registerUrl`, register the key and put the entry it shows
into `trusted-keys.json`. Commit this to `main`: it is the starting point of trust.
Register a second key as a backup. Without a trusted key nobody can approve
adding a new one.

To protect other repositories, see [Protect a repository](#protect-a-repository).

### 6. Check it

```sh
python3 -m unittest discover -s tests
python3 tests/e2e_browser.py --chrome "$(which google-chrome || which chromium)"
xvfb-run -a python3 tests/e2e_side_panel.py --chrome "$(which google-chrome || which chromium)"
curl -sI https://example.com/tools/pr-sign/ | grep -i content-security-policy
```

Then open a pull request that changes a protected path, sign it, merge it with
**Create a merge commit**, and see the `yubikey-pr-gate` workflow pass. Merge one
without a signature too and see it fail. A gate that was never seen failing is not
tested. In a real repository, do that on a throwaway branch or repository, because
`--since-adoption` keeps failing until that merge is gone from the history.

### How the parts fit, for changing the code

| To change | Look at |
| --- | --- |
| What is signed, and the trailers | [docs/FORMAT.md](docs/FORMAT.md). Change the pages and `verifier/yubikey_pr_gate/core.py` together. |
| Where the button appears on GitHub | `extension/src/content-github.js`, `isCommitMessageBox()` |
| Side panel, popup, which key signs | `extension/src/background.js` |
| WebAuthn calls | `register-page/index.html`, `sign-app/index.html` |
| ML-DSA-65 derivation | `tools/pq/pq.js`, then `npm ci --ignore-scripts && npm run build` there |
| Rules by path | `Policy` in `core.py`, `verify_commit()` in `gitgate.py` |
| What each design choice protects against | [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) |

Messages between the parts: GitHub page → `background.js` (`sign`) → sign page
(request in the URL's `#sign=` fragment) → `content-register.js` (`page-signed`)
→ `background.js` → GitHub page, which fills the merge message. The sign page is
separate because browsers let only its own host use the credential.

## Status

Proof of concept → reusable tool. What has been tested:

* Verifier: unit tests (tampering, wrong key/origin/RP, missing touch, expiry,
  multi-reviewer, self-trusting PR, evil merge, direct push) and checked against
  the `cryptography` library.
* Register page: end-to-end test in headless Chrome with the DevTools virtual
  authenticator. The tokens it produces verify with the Python gate.
* Chrome extension: end-to-end test in headless Chrome. The built extension
  stores the registered key, the button on a *mock* PR page opens the sign tab,
  and the signed trailers are appended to the merge message box and verify.
  The selectors for the real GitHub UI (merge textarea, head SHA field) are best
  effort, because GitHub changes its DOM. When nothing matches, the trailers
  are copied to the clipboard, and the background script falls back to the REST
  API for the head SHA.

## License

MIT, see [LICENSE](LICENSE).
