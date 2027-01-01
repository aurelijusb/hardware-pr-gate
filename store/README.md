# Chrome Web Store publishing

The extension is published as **Unlisted**: it doesn't appear in search, and
only people with the store link can install it. Users get automatic updates
instead of reinstalling a zip by hand. The link doesn't grant anything: a
signature only counts if its key is in a repository's `trusted-keys.json`.

## One-time setup (done by the owner, in a browser)

0. **Make this repository public**, or remove its links from the description
   and privacy policy: reviewers and users can't open a private one, and nobody
   else can run the verifier.
1. **Developer account**: https://chrome.google.com/webstore/devconsole.
   Register (one-time $5 fee) with a Google account that has 2-step
   verification.
2. **First upload** (the API cannot create items):
   `python3 extension/build.py config/aurelijus.banelis.lt.json --store`, then
   **New item** and upload `dist/aurelijus.banelis.lt-store.zip` (built without the
   manifest `key`, which the store rejects).
3. **Fill in the tabs** with the texts below:
   - *Store listing*: description, category **Developer Tools**, icon
     `store/store-icon-128.png`, screenshots `store/screenshots/*.png`.
   - *Privacy*: single purpose, permission justifications, data usage, and
     privacy policy URL.
   - *Distribution*: visibility **Unlisted**.
4. **Submit for review.** The 32-character item ID in the URL is
   `CWS_EXTENSION_ID`. The publisher ID is under Dashboard > Publisher >
   Settings.
5. **CI credentials** (for automatic updates). The Chrome Web Store API docs
   describe this in https://developer.chrome.com/docs/webstore/using-api.
   1. Google Cloud console: create a project and enable the **Chrome Web Store
      API**.
   2. Create an OAuth consent screen (External, add yourself as a test user)
      and an **OAuth client** (Web application) with redirect URI
      `https://developers.google.com/oauthplayground`.
   3. In the OAuth Playground (gear icon: *Use your own OAuth credentials*),
      authorize scope `https://www.googleapis.com/auth/chromewebstore` and
      exchange the code for a **refresh token**.
   4. In GitHub repo settings, under Environments, create `chrome-web-store`
      (optionally with *Required reviewers*). Add the secrets
      `CWS_CLIENT_ID`, `CWS_CLIENT_SECRET` and `CWS_REFRESH_TOKEN`, and the
      variables `CWS_PUBLISHER_ID` and `CWS_EXTENSION_ID`.

   A refresh token from an OAuth app left in *Testing* status expires after
   7 days. Set the consent screen to *In production*. Verification isn't
   needed for personal use.

6. **Side panel for the store build.** The store assigned the ID
   `mfplfaeilkomjdokemnkkgmdbchohbek`; unpacked builds use the fixed
   `manifestKey` ID `lmeemanoeannmljafpkejdiehldjojdn`. Both must be in the
   register page's `frame-ancestors` (`print-csp.py --frame-ancestors …`) and in
   every repository's `policy.json` `allowed_top_origins`. Without the first,
   signing falls back to a popup window; without the second, side panel
   signatures are rejected.

## Releasing an update

Bump `extension/version.txt` in a PR and merge it with a YubiKey-signed merge
commit. `publish-extension.yml` then:

1. runs the YubiKey gate over all history since the baseline in `yubikey-pr-gate.yml` (unsigned code is
   never published),
2. builds the zip,
3. uploads it, and submits it for review with the visibility kept as set in
   the dashboard (Unlisted).

Without the CWS_* settings, the publish step skips with a notice.
`python3 extension/publish.py <zip> --no-publish` uploads a draft by hand.

## Store texts

**Name:** Hardware PR Gate (from the package: `name` in `config/*.json`)

**Summary (132 chars max, from the package: `manifest.template.json`):**
Approve GitHub pull requests by touching a hardware security key. Adds the
signature to the merge commit. Supports YubiKey.

**Description:**

> Hardware-backed human approval for pull requests.
>
> AI agents and bots can write code and open pull requests. High-risk changes should still be approved by a person who physically touched a security key. Hardware PR Gate adds a signing button next to GitHub's merge message field. When you click it, you see what you are approving (repository, PR number, head commit) and touch your security key. A WebAuthn signature over exactly that commit is then added to the merge commit message as a Review-Signature trailer.
>
> To enforce it, set up the open-source verifier in your CI (GitHub Actions, CircleCI) or an AWS Lambda, so it runs before deploying. It checks the signature, the physical-touch flag, the trusted key list and that the signed commit is the one that was merged. Several reviewers can co-sign one merge.
>
> Optional: register a key with "Require PIN". Each approval then needs the PIN and a touch, and carries a second, post-quantum signature (ML-DSA-65).
>
> Currently supported: YubiKey. Other FIDO2 security keys use the same standard (WebAuthn ES256) but have not been tested.
>
> - The ES256 private key never leaves the security key. The ML-DSA-65 key is derived from the security key for each signature and never stored
> - No backend, no accounts, no tracking
> - Your public key and signatures are added to the merge commit message, so anyone with the repository and your trusted key list can verify them offline
> - Export and import your configuration to use the same key in another browser
> - Choose "Create a merge commit" when merging, so the signature stays in the git history
>
> Built for https://aurelijus.banelis.lt/tools/yubikey-pr-register/
> Source code and verifier: https://github.com/aurelijusb/hardware-pr-gate
>
> Independent project, not affiliated with or endorsed by Yubico or GitHub.

**Category:** Developer Tools · **Language:** English

**Privacy policy URL:** https://aurelijus.banelis.lt/tools/yubikey-pr-register/privacy.html

**Single purpose:** Sign GitHub pull request approvals with a hardware
security key, and add the signature to the merge commit message.

**Permission justifications:**

| Permission | Justification |
| --- | --- |
| `storage` | Stores the public keys and credential ID of the user's registered security key, and the signing option, locally. |
| `clipboardWrite` | Copies the generated signature to the clipboard, as a fallback when GitHub's merge message box can't be found. |
| `sidePanel` | Shows the approval page (repository, PR, head commit) next to the pull request while the user signs. |
| Host `https://api.github.com/*` | Reads the head commit SHA of the pull request being signed, so that the signature covers the exact commit. |
| Content script on `https://github.com/*` | Adds the signing button on pull request pages and puts the signature into the merge commit message box. GitHub is a single-page app, so the script is injected site-wide and only acts on `/pull/<n>` URLs. |
| Content script on the register page | Relays registration and signing results from the HTTPS register/sign page (which owns the WebAuthn relying party ID) to the extension. |
| Remote code | No. All code is in the package. |

**Data usage (Privacy tab):** collects *Authentication information* only (the
security key's public key and credential ID, stored locally). Tick the three certifications: not sold to third parties, not
used for unrelated purposes, not used for creditworthiness.
