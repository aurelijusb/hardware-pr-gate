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
from fake_authenticator import FakeKey
from mldsa_signer import SigningKey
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
        status("With ES256 and ML-DSA-65")
        pin_signed = output()
        ok = verify_statement(pin_signed, keys, Policy(require_user_verification=True), text, require_pq=True)
        assert ok.ok and ok.user_verified and ok.pq_verified, ok
        pin_entry = cdp.eval("localStorage.getItem('ypg-sign-keys')")
        # A phone that returns no PRF result: ES256 stays usable, with a warning
        cdp.eval("PublicKeyCredential.prototype.getClientExtensionResults = () => ({})")
        click("sign-approve")
        status("Without ML-DSA-65")
        weak = output()
        assert cdp.eval("document.getElementById('status').className") == "bad"
        assert verify_statement(weak, keys, Policy(), text).ok and not verify_statement(weak, keys, Policy(), text, require_pq=True).ok

        # Verify tab: a signature made here, straight from its result
        click("check")
        status("Valid.")
        assert cdp.eval("document.getElementById('verdicts').textContent.includes('<b>ok</b>')")

        click("tab-pr")  # no silent downgrade for pull requests
        fill("pr-url", f"https://github.com/{REPO}/pull/42")
        fill("head-sha", HEAD)
        click("sign-pr")
        status("returned no secret")
        assert cdp.eval("document.getElementById('result').hidden")

        # ... and against the same cases as the Python verifier
        rp = {"rp_id": "localhost", "origin": url.rstrip("/")}
        good, other = FakeKey.generate("anna", pq=SigningKey(bytes(32)), **rp), FakeKey.generate("eve", **rp)
        cdp.eval(f"localStorage.setItem('ypg-sign-keys', {json.dumps(json.dumps([good.trusted_entry()]))})")
        open_page("#verify")

        def check(message: str) -> tuple[bool, str]:
            fill("signed", message)
            click("verify")
            cdp.wait_for("document.getElementById('status').textContent")
            return cdp.eval("document.getElementById('status').className") == "ok", cdp.eval("document.getElementById('verdicts').innerText")

        top = "chrome-extension://" + "a" * 32
        token = good.token(REPO, 42, HEAD, flags=5)
        pq = good.pq_trailer(token)
        line = f"Review-Signature: {token}\n"
        h, p, *rest = token.split(".")
        forged = base64.urlsafe_b64encode(json.dumps({**json.loads(base64.urlsafe_b64decode(p + "==")), "pr": 43}).encode()).decode().rstrip("=")
        flip = lambda s, i: s[:i] + ("A" if s[i] != "A" else "B") + s[i + 1:]  # noqa: E731
        cases = [
            ("both", line + pq, True), ("no pq", line, True), ("crlf", ("x\n\n" + line + pq).replace("\n", "\r\n"), True),
            ("wrapped", line.replace(token, token[:80] + "\n  " + token[80:]), True),
            ("extension", "Review-Signature: " + good.token(REPO, 42, HEAD, top_origin=top), True),
            ("framed", "Review-Signature: " + good.token(REPO, 42, HEAD, top_origin="https://evil.example"), False),
            ("bad pq", line + flip(pq, 300), False), ("two pq", line + pq + "\n" + pq, False),
            ("foreign pq", line + "Review-Signature-PQ: " + "A" * 43 + ".AAAA", False),
            ("unknown key", "Review-Signature: " + other.token(REPO, 42, HEAD), False),
            ("one of two", line + "Review-Signature: " + other.token(REPO, 42, HEAD), False),
            ("other details", "Review-Signature: " + ".".join([h, forged, *rest]), False),
            ("bad es256", "Review-Signature: " + flip(token, len(token) - 20), False),
            ("no touch", "Review-Signature: " + good.token(REPO, 42, HEAD, flags=0), False),
            ("other origin", "Review-Signature: " + good.token(REPO, 42, HEAD, origin="https://evil.example"), False),
            ("statement as review", "Review-Signature: " + good.statement("x").split("Statement-Signature: ")[1].strip(), False),
            ("cut", line[:-40], False), ("empty", "Merge", False),
        ]
        trusted, policy = load_trusted_keys([good.trusted_entry()]), Policy(allowed_top_origins=[top])
        for name, message, want in cases:
            got, shown = check(message)
            assert got is want, (name, got, shown)
            assert ("Signed by" in shown) is (want or name == "one of two" or name == "foreign pq"), (name, shown)
            if name != "one of two":  # the gate counts valid signers, the page reports every problem
                assert verify_message(message, trusted, policy, Expected(repository=REPO, head_sha=HEAD)).ok is want, name
        _, shown = check(line + pq)
        assert all(x in shown for x in ("anna", REPO, "#42", HEAD, "ML-DSA-65, valid", "Used")), shown
        shot("verify")
        changed = signed.replace("deploy the site", "delete the site")
        cdp.eval(f"localStorage.setItem('ypg-sign-keys', {json.dumps(json.dumps([entry]))})")
        ok_, shown = check(changed)
        assert ok_ and "differs from the signed text" in shown and "deploy the site" in shown, shown
        # Text with ML-DSA-65
        cdp.eval(f"localStorage.setItem('ypg-sign-keys', {json.dumps(pin_entry)})")
        sig = pin_signed.index("Statement-Signature-PQ: ") + 300
        for name, message, want, row in [
            ("valid", pin_signed, True, "ML-DSA-65, valid"), ("removed", pin_signed.split("\nStatement-Signature-PQ")[0], True, "Missing, although"),
            ("changed", flip(pin_signed, sig), False, "not valid"),
            ("as review", pin_signed.replace("Statement-Signature-PQ", "Review-Signature-PQ"), False, "belongs to none"),
        ]:
            got, shown = check(message)
            assert got is want and row in shown, (name, got, shown)
        print("SIGN APP E2E PASSED")
        return 0
    finally:
        cdp.close()
        srv.shutdown()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
