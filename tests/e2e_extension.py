#!/usr/bin/env python3
"""End-to-end test of the Chrome extension + register page + verifier.

Builds the extension for a localhost register URL, loads it into headless
Chrome (CDP ``Extensions.loadUnpacked``), registers a virtual authenticator
through the page (the extension must pick the key up), asks the extension's
background worker to sign a PR approval (it opens the sign tab; we click the
button the human would), and verifies the returned trailers.

    python3 tests/e2e_extension.py [--chrome /usr/bin/google-chrome]
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verifier"))
sys.path.insert(0, str(ROOT / "extension"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build as ext_build  # noqa: E402
import e2e_browser as eb  # noqa: E402
from yubikey_pr_gate.core import Expected, Policy, load_trusted_keys, verify_message  # noqa: E402

REPO = "aurelijusb/youbikey-pr-gate"
HEAD = "c0ffee0551e6c45244adef2d17ded952746f087c"


def attach(cdp: eb.Cdp, target_id: str) -> None:
    cdp.session = cdp.call("Target.attachToTarget", {"targetId": target_id, "flatten": True}, session=False)["sessionId"]


def find_target(cdp: eb.Cdp, pred, timeout: float = 10) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        for t in cdp.call("Target.getTargets", session=False)["targetInfos"]:
            if pred(t):
                return t
        time.sleep(0.2)
    raise TimeoutError("target not found")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium") or "/opt/pw-browsers/chromium")
    args = ap.parse_args()

    work = Path(tempfile.mkdtemp(prefix="ypg-ext-"))
    site = work / "site"
    (site / "tools").mkdir(parents=True)
    shutil.copy(ROOT / "register-page" / "index.html", site / "tools" / "index.html")
    # Minimal stand-in for a GitHub PR page with the classic merge form fields.
    pr_dir = site / REPO / "pull" / "7"
    pr_dir.mkdir(parents=True)
    (pr_dir / "index.html").write_text(
        f'<!doctype html><title>PR</title><form><input type="hidden" name="head_sha" value="{HEAD}">'
        '<textarea name="commit_message" id="merge_message_field">Do the thing</textarea></form>'
    )
    srv, port = eb.serve(site)
    origin = f"http://localhost:{port}"
    register_url = f"{origin}/tools/"
    cfg_path = work / "cfg.json"
    cfg_path.write_text(json.dumps({
        "registerUrl": register_url, "githubOrigins": [origin], "githubApi": f"{origin}/no-api",
    }))
    ext_dir = ext_build.build(ext_build.load_config(cfg_path), work / "dist", "0.0.1")

    orig_popen = subprocess.Popen

    def popen(cmd, **kw):  # Extensions.loadUnpacked needs this flag
        return orig_popen([cmd[0], "--enable-unsafe-extension-debugging", *cmd[1:]], **kw)

    eb.subprocess.Popen = popen  # type: ignore[assignment]
    cdp = eb.Cdp(args.chrome, str(work / "profile"))
    eb.subprocess.Popen = orig_popen  # type: ignore[assignment]
    try:
        ext_id = cdp.call("Extensions.loadUnpacked", {"path": str(ext_dir)}, session=False)["id"]
        print("extension loaded:", ext_id)

        # The virtual authenticator must exist on every page target that calls WebAuthn.
        def add_authenticator():
            cdp.call("WebAuthn.enable")
            return cdp.call("WebAuthn.addVirtualAuthenticator", {"options": {
                "protocol": "ctap2", "transport": "usb", "hasResidentKey": False,
                "hasUserVerification": False, "automaticPresenceSimulation": True}})["authenticatorId"]

        # 1. Register on the page; the extension's content script forwards the key.
        page = cdp.call("Target.createTarget", {"url": "about:blank"}, session=False)["targetId"]
        attach(cdp, page)
        cdp.call("Page.enable")
        auth_id = add_authenticator()
        cdp.goto(register_url + "?reviewer=ext-e2e")
        cdp.eval("document.getElementById('btn-register').click()")
        entry = json.loads(cdp.wait_for("document.getElementById('trusted-entry').textContent"))
        cdp.wait_for("!document.getElementById('ext-registered').hidden")
        print("registered + acknowledged by extension:", entry["kid"])
        cred = cdp.call("WebAuthn.getCredentials", {"authenticatorId": auth_id})["credentials"][0]

        # 2. The options page sees the stored key.
        opts = cdp.call("Target.createTarget", {"url": f"chrome-extension://{ext_id}/options.html"}, session=False)["targetId"]
        attach(cdp, opts)
        # The target starts on about:blank; wait until the extension page itself is live.
        cdp.wait_for("location.protocol === 'chrome-extension:' && document.readyState === 'complete' && !!chrome.storage?.local")
        stored = cdp.eval("chrome.storage.local.get('keys').then(r => r.keys.map(k => k.kid))")
        assert stored == [entry["kid"]], stored

        # 2b. On the (mock) PR page, the content script adds the button; click it.
        gh = cdp.call("Target.createTarget", {"url": f"{origin}/{REPO}/pull/7/"}, session=False)["targetId"]
        attach(cdp, gh)
        cdp.wait_for("!!document.getElementById('ypg-sign-btn')")
        cdp.eval("document.getElementById('ypg-sign-btn').click()")

        # 3. The extension opened the sign tab: act as the human.
        sign_tab = find_target(cdp, lambda t: t["type"] == "page" and "#sign=" in t["url"])
        attach(cdp, sign_tab["targetId"])
        cdp.call("Page.enable")
        aid = add_authenticator()
        cdp.call("WebAuthn.addCredential", {"authenticatorId": aid, "credential": cred})
        cdp.wait_for("document.readyState === 'complete' && !document.getElementById('sign').hidden")
        shown = cdp.eval("document.getElementById('sign-table').innerText")
        assert REPO in shown and HEAD in shown, shown
        cdp.eval("document.getElementById('btn-sign').click()")

        attach(cdp, gh)
        body = cdp.wait_for(
            "(v => v.includes('Review-Signature:') && v)(document.getElementById('merge_message_field').value)", timeout=20
        )
        print("merge message after extension:\n" + "\n".join(l[:100] for l in body.splitlines()))

        message = f"Merge pull request #7 from x/y\n\n{body}\n"
        result = verify_message(message, load_trusted_keys({"keys": [entry]}), Policy(), Expected(repository=REPO, head_sha=HEAD))
        print("verify:", result.ok, result.reviewers, result.errors)
        print("EXTENSION E2E PASSED" if result.ok else "EXTENSION E2E FAILED")
        return 0 if result.ok else 1
    finally:
        cdp.close()
        srv.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
