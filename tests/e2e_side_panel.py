#!/usr/bin/env python3
"""Sign two pull requests in a row in Chrome's real side panel.

Headless Chrome has no side panel, so this needs a display:

    xvfb-run -a python3 tests/e2e_side_panel.py [--chrome /usr/bin/google-chrome]

The PRs are opened one after the other in one tab, like a reviewer would. Each
must get its own signature, and the panel must close after each. The key asks
for a PIN, so each approval carries ES256 and ML-DSA-65. The first two PRs are
signed with the single click on GitHub, the third with auto-sign switched off,
and for the last one the panel is closed instead of signing.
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

import e2e_browser as eb
from e2e_extension import REPO, ROOT, attach, ext_build, find_target
from yubikey_pr_gate.core import Expected, Policy, load_trusted_keys, verify_message

HEADS = {7: "7" * 40, 8: "8" * 40, 9: "9" * 40, 10: "a" * 40}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium") or "/opt/pw-browsers/chromium")
    args = ap.parse_args()

    work = Path(tempfile.mkdtemp(prefix="ypg-panel-"))
    site = work / "site"
    (site / "tools").mkdir(parents=True)
    # A virtual credential copied to the panel loses its PRF secret, so the PRF
    # output is fixed here. e2e_browser.py covers the real one.
    page = site / "tools/index.html"
    page.write_text((ROOT / "register-page/index.html").read_text().replace("<script>", """<script>
      PublicKeyCredential.prototype.getClientExtensionResults = () => ({ prf: { results: { first: new Uint8Array(32).fill(7).buffer } } });
    </script>
    <script>""", 1))
    for pr, head in HEADS.items():
        commits = site / REPO / "pull" / str(pr) / "commits"
        commits.mkdir(parents=True)
        (commits / "index.html").write_text(f'<script type="application/json">{{"headSha":"{head}"}}</script>')
        (commits.parent / "index.html").write_text(
            f'<!doctype html><title>PR {pr}</title><textarea name="commit_message">Title</textarea>')

    manifest_key = json.loads((ROOT / "config/aurelijus.banelis.lt.json").read_text())["manifestKey"]
    ext_origin = f"chrome-extension://{ext_build.extension_id(manifest_key)}"
    srv, port = eb.serve(site, frame_ancestors=[ext_origin], page=page)
    origin = f"http://localhost:{port}"
    cfg = work / "cfg.json"
    cfg.write_text(json.dumps({"registerUrl": f"{origin}/tools/", "githubOrigins": [origin],
                               "githubApi": f"{origin}/no-api", "manifestKey": manifest_key}))
    ext_dir = ext_build.build(ext_build.load_config(cfg), work / "dist", "0.0.1")

    orig_popen = subprocess.Popen
    eb.subprocess.Popen = lambda cmd, **kw: orig_popen(  # type: ignore[assignment,misc]
        [cmd[0], "--enable-unsafe-extension-debugging", "--window-size=1400,900", *(c for c in cmd[1:] if "headless" not in c)], **kw)
    cdp = eb.Cdp(args.chrome, str(work / "profile"))
    eb.subprocess.Popen = orig_popen  # type: ignore[assignment]

    def authenticator(cred: dict | None = None) -> str:
        cdp.call("WebAuthn.enable")
        aid = cdp.call("WebAuthn.addVirtualAuthenticator", {"options": eb.PIN_KEY})["authenticatorId"]
        if cred:
            cdp.call("WebAuthn.addCredential", {"authenticatorId": aid, "credential": cred})
        return aid

    def targets(part: str) -> list[dict]:
        return [t for t in cdp.call("Target.getTargets", session=False)["targetInfos"] if part in t["url"]]

    def finish(pr: int, head: str) -> None:
        attach(cdp, tab)
        body = cdp.wait_for("(v => v.includes('Review-Signature:') && v)(document.querySelector('textarea').value)")
        res = verify_message(f"Merge\n\n{body}\n", keys, Policy(allowed_top_origins=[ext_origin]), Expected(repository=REPO, head_sha=head), require_pq=True)
        assert res.ok and res.signatures[0].user_verified, res
        end = time.time() + 5
        while targets("/sidepanel.html") and time.time() < end:
            time.sleep(0.2)
        closed = not targets("/sidepanel.html")
        print(f"PR {pr}: signed in the side panel, panel closed: {closed}", flush=True)
        assert closed, "the side panel stayed open"

    try:
        ext_id = cdp.call("Extensions.loadUnpacked", {"path": str(ext_dir)}, session=False)["id"]
        tab = cdp.call("Target.createTarget", {"url": "about:blank"}, session=False)["targetId"]
        attach(cdp, tab)
        cdp.call("Page.enable")
        aid = authenticator()
        cdp.goto(f"{origin}/tools/?reviewer=panel")
        cdp.eval("document.getElementById('require-pin').click()")
        cdp.eval("document.getElementById('btn-register').click()")
        cdp.wait_for("!document.getElementById('ext-registered').hidden")
        entry = json.loads(cdp.eval("document.getElementById('trusted-entry').textContent"))
        cred = cdp.call("WebAuthn.getCredentials", {"authenticatorId": aid})["credentials"][0]
        keys = load_trusted_keys({"keys": [entry]})

        srv.page_delay = 1.5  # time to plug the virtual key into the panel before the page asks for it

        for pr, head in HEADS.items():
            if pr == 9:
                opts = cdp.call("Target.createTarget", {"url": f"chrome-extension://{ext_id}/options.html", "background": True}, session=False)["targetId"]
                attach(cdp, opts)
                cdp.wait_for("document.readyState === 'complete' && document.getElementById('auto-sign')?.checked")
                cdp.eval("document.getElementById('auto-sign').click()")
                cdp.wait_for("chrome.storage.local.get('autoSign').then(r => r.autoSign === false)")
                cdp.call("Target.closeTarget", {"targetId": opts}, session=False)
                cdp.call("Target.activateTarget", {"targetId": tab}, session=False)
            attach(cdp, tab)
            cdp.call("Page.navigate", {"url": f"{origin}/{REPO}/pull/{pr}/"})
            cdp.wait_for(f"document.title === 'PR {pr}' && !!document.querySelector('.ypg-inline-sign')")
            time.sleep(0.3)
            # A real click: sidePanel.open() needs a user gesture.
            x, y = cdp.eval("(r => [r.x + r.width / 2, r.y + r.height / 2])(document.querySelector('.ypg-inline-sign').getBoundingClientRect())")
            for kind in ("mousePressed", "mouseReleased"):
                cdp.call("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1})

            panel = find_target(cdp, lambda t: "/sidepanel.html" in t["url"])
            attach(cdp, panel["targetId"])
            authenticator(cred)
            if pr < 9:  # nobody clicks in the panel
                finish(pr, head)
                continue
            find_target(cdp, lambda t: t["type"] == "iframe" and "#sign=" in t["url"])
            frames = [t for t in targets("#sign=") if t["type"] == "iframe"]
            assert len(frames) == 1 and not [t for t in targets("#sign=") if t["type"] == "page"], (pr, targets("#sign="))
            attach(cdp, frames[0]["targetId"])
            cdp.wait_for("document.readyState === 'complete' && !document.getElementById('sign').hidden")
            shown = cdp.eval("document.getElementById('sign-table').innerText")
            assert head in shown, f"panel for PR {pr} shows another request:\n{shown}"
            time.sleep(1)
            assert cdp.eval("document.getElementById('status').hidden"), "asked for the key although auto-sign is off"
            if pr == 10:
                cdp.call("Target.closeTarget", {"targetId": panel["targetId"]}, session=False)
                attach(cdp, tab)
                cdp.wait_for("document.body.innerText.includes('The side panel was closed before signing.') && !document.querySelector('.ypg-inline-sign').disabled")
                assert "Review-Signature" not in cdp.eval("document.querySelector('textarea').value")
                print("PR 10: panel closed, button usable again", flush=True)
                continue
            cdp.eval("document.getElementById('btn-sign').click()")
            finish(pr, head)
        print("SIDE PANEL E2E PASSED")
        return 0
    finally:
        cdp.close()
        srv.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
