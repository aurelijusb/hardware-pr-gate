#!/usr/bin/env python3
"""End-to-end test of sign-app/: a phone-sized page, a virtual NFC key, the verifier.

    python3 tests/e2e_sign_app.py [--chrome /usr/bin/google-chrome] [--shots DIR]
"""

from __future__ import annotations

import argparse
import base64
import json
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

from e2e_browser import HEAD, PIN_KEY, REPO, ROOT, Cdp, serve
from yubikey_pr_gate.core import Expected, Policy, load_trusted_keys, verify_message, verify_statement


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium") or "/opt/pw-browsers/chromium")
    ap.add_argument("--shots", type=Path, help="also save screenshots here")
    args = ap.parse_args()

    srv, port = serve(ROOT / "sign-app", page=ROOT / "sign-app/index.html")
    url = f"http://localhost:{port}/"
    profile = tempfile.mkdtemp(prefix="ypg-app-")
    cdp = Cdp(args.chrome, profile)

    def open_page(fragment: str = "") -> None:
        cdp.call("Page.navigate", {"url": "about:blank"})
        cdp.call("Page.navigate", {"url": url + fragment})
        cdp.wait_for("document.readyState === 'complete' && !!document.querySelector('[aria-selected=true]')")

    def click(id_: str) -> None:
        cdp.eval(f"document.getElementById('{id_}').click()")

    def fill(id_: str, value: str) -> None:
        cdp.eval(f"(e => {{ e.value = {json.dumps(value)}; e.dispatchEvent(new Event('input')); }})(document.getElementById('{id_}'))")

    def output() -> str:
        return cdp.wait_for("!document.getElementById('result').hidden && document.getElementById('output').value")

    def status(text: str) -> None:
        cdp.wait_for(f"document.getElementById('status').textContent.includes({json.dumps(text)})")

    def shot(name: str) -> None:
        if args.shots:
            data = cdp.call("Page.captureScreenshot", {"captureBeyondViewport": True})["data"]
            (args.shots / f"{name}.png").write_bytes(base64.b64decode(data))

    try:
        target = cdp.call("Target.createTarget", {"url": "about:blank"}, session=False)["targetId"]
        cdp.session = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True}, session=False)["sessionId"]
        cdp.call("Page.enable")
        cdp.call("Emulation.setDeviceMetricsOverride", {"width": 393, "height": 852, "deviceScaleFactor": 2, "mobile": True})
        cdp.call("WebAuthn.enable")
        touch_id = cdp.call("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "nfc", "hasResidentKey": False,
            "hasUserVerification": False, "automaticPresenceSimulation": True, "isUserVerified": False,
        }})["authenticatorId"]

        # A prefilled link on a device without keys, then register
        link = f"#pr={quote(f'https://github.com/{REPO}/pull/42', safe='')}&head={HEAD}"
        open_page(link)
        status("no key yet")
        click("tab-keys")
        fill("reviewer", "e2e")
        click("register")
        status("Registered")
        entry = json.loads(cdp.eval("localStorage.getItem('ypg-sign-keys')"))[0]
        keys = load_trusted_keys({"keys": [entry]})
        shot("keys")

        # Forget the key, then import it from trusted-keys.json (key registered elsewhere)
        cdp.eval("localStorage.clear()")
        open_page()
        click("tab-keys")
        fill("import-json", json.dumps({"keys": [{**entry, "kid": "A" * 43}]}))
        click("import")
        status("does not match its public key")
        fill("import-json", json.dumps({"keys": [entry]}))
        click("import")
        status("Added 1 key")

        # Pull request: same token as the extension makes, so the gate accepts it
        open_page(link)
        click("sign-pr")
        message = f"Merge pull request #42 from x/y\n\nTitle\n\n{output()}\n"
        shot("pr")
        assert verify_message(message, keys, Policy(), Expected(repository=REPO, head_sha=HEAD)).ok
        assert not verify_message(message, keys, Policy(), Expected(repository=REPO, head_sha="0" * 40)).ok
        fill("head-sha", "b0b92c0")
        assert cdp.eval("document.getElementById('result').hidden"), "stale signature still shown"
        click("sign-pr")
        status("full 40-character")

        # Text decision
        text = "Routine 2026-12-27#7:\n  deploy the site? Ąžuolas <b>ok</b>"
        open_page(f"#text={quote(text)}")
        click("sign-approve")
        signed = output()
        shot("text")
        ok = verify_statement(signed.replace("\n", "\r\n"), keys, Policy(), f"\n{text}\r\n")
        assert ok.ok and ok.payload["decision"] == "approve", ok
        assert not verify_statement(signed, keys, Policy(), "other text").ok
        assert not verify_message(signed.replace("Statement-Signature", "Review-Signature"), keys, Policy(binding="none"), Expected()).ok
        click("sign-reject")
        no = verify_statement(cdp.wait_for("!document.getElementById('sign-reject').disabled && document.getElementById('output').value"), keys, Policy(), text)
        assert no.ok and no.payload["decision"] == "reject", no
        fill("text", signed)
        click("sign-approve")
        status("already contains a signature")

        # A key with PIN: both signatures on a pull request, ES256 with PIN on text
        cdp.call("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": touch_id})
        cdp.call("WebAuthn.addVirtualAuthenticator", {"options": {**PIN_KEY, "transport": "nfc"}})
        cdp.eval("localStorage.clear()")
        open_page(link)
        click("tab-keys")
        fill("reviewer", "e2e-pin")
        click("require-pin")
        shot("register-pin")
        click("register")
        status("Registered. Copy")
        keys = load_trusted_keys(json.loads(cdp.eval("localStorage.getItem('ypg-sign-keys')")))
        click("tab-pr")
        fill("pr-url", f"https://github.com/{REPO}/pull/42")
        fill("head-sha", HEAD)
        click("sign-pr")
        res = verify_message(f"Merge\n\n{output()}\n", keys, Policy(require_user_verification=True), Expected(repository=REPO, head_sha=HEAD), require_pq=True)
        assert res.ok and res.signatures[0].pq_verified, res
        open_page(f"#text={quote(text)}")
        click("sign-approve")
        ok = verify_statement(output(), keys, Policy(require_user_verification=True), text)
        assert ok.ok and ok.user_verified, ok
        print("SIGN APP E2E PASSED")
        return 0
    finally:
        cdp.close()
        srv.shutdown()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
