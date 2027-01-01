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
import os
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
HEAD8 = "8badf00d51e6c45244adef2d17ded952746f087c"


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
    # Mock 1 (PR #7): classic merge form (named textarea, hidden head_sha input).
    pr_dir = site / REPO / "pull" / "7"
    pr_dir.mkdir(parents=True)
    (pr_dir / "index.html").write_text(
        f'<!doctype html><title>PR</title><form><input type="hidden" name="head_sha" value="{HEAD}">'
        '<textarea name="commit_message" id="merge_message_field">Do the thing</textarea></form>'
    )
    (pr_dir / "commits").mkdir()
    (pr_dir / "commits" / "index.html").write_text(
        '<script type="application/json" data-target="react-app.embeddedData">'
        f'{{"payload":{{"pullRequestsCommitsRoute":{{"headSha":"{HEAD}"}}}}}}</script>'
    )
    # Mock 2 (PR #8): current React UI, markup copied from GitHub's
    # "Confirm merge" dialog (Primer FormControl/TextInput wrappers, textarea
    # identified only by <label for> "Extended description"). It is rendered
    # only after "Merge pull request" is clicked; the head SHA is only in
    # embedded JSON.
    dialog = (
        '<div role="dialog" aria-labelledby="_r_91_" aria-modal="true" data-component="Dialog">'
        '<h1 id="_r_91_">Confirm merge</h1><div data-component="Dialog.Body"><div>'
        '<div data-has-label="" data-component="FormControl"><label for="_r_95_" id="_r_95_-label">Commit message</label>'
        '<span data-component="TextInput"><input id="_r_95_" type="text" value="Merge pull request #8 from x/y"></span></div>'
        '<div data-has-label="" data-component="FormControl"><label for="_r_9b_" id="_r_9b_-label">Extended description</label>'
        '<span data-component="TextInput"><textarea data-component="Textarea" rows="7" cols="30" '
        'placeholder="Add an optional extended description…" id="_r_9b_" aria-describedby="">Second PR</textarea></span></div>'
        '<button type="button" data-telemetry-action="pull_requests.merge.confirm_merge">Confirm merge</button>'
        '</div></div></div>'
    )
    pr8 = site / REPO / "pull" / "8"
    pr8.mkdir(parents=True)
    (pr8 / "index.html").write_text(
        "<!doctype html><title>PR 8</title>"
        f'<script type="application/json" data-target="react-app.embeddedData">{{"payload":{{"pullRequestsConversationsRoute":{{"pullRequest":{{"headSha":"{HEAD8}"}}}}}}}}</script>'
        '<button id="merge">Merge pull request</button><div id="root"></div>'
        f"<script>const DIALOG = {json.dumps(dialog)};"
        "document.getElementById('merge').onclick = () => { document.getElementById('root').innerHTML = DIALOG; };</script>"
    )
    # Same fixed manifest key as production, so the extension id (and the
    # CSP frame-ancestors that lets the side panel frame the page) is known.
    manifest_key = json.loads((ROOT / "config" / "aurelijus.banelis.lt.json").read_text())["manifestKey"]
    ext_origin = f"chrome-extension://{ext_build.extension_id(manifest_key)}"
    # YPG_PANEL_BLOCKED=1: serve the page with frame-ancestors 'none' (like a
    # site that hasn't allowed the extension yet): the side panel must fall
    # back to a popup window.
    blocked = os.environ.get("YPG_PANEL_BLOCKED") == "1"
    srv, port = eb.serve(site, frame_ancestors=None if blocked else [ext_origin])
    origin = f"http://localhost:{port}"
    register_url = f"{origin}/tools/"
    cfg_path = work / "cfg.json"
    cfg_path.write_text(json.dumps({
        "registerUrl": register_url, "githubOrigins": [origin], "githubApi": f"{origin}/no-api",
        "manifestKey": manifest_key,
        "sidePanel": False,  # clicks open the popup; e2e_side_panel.py covers the real panel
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
        assert f"chrome-extension://{ext_id}" == ext_origin, (ext_id, ext_origin)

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

        # 2b. Export the configuration, forget the key, import it again.
        cdp.eval("URL.createObjectURL = (b) => { b.text().then(t => window.__export = t); return 'about:blank#'; };"
                 "HTMLAnchorElement.prototype.click = function () { window.__name = this.download; };"
                 "document.getElementById('btn-export').click()")
        exported = cdp.wait_for("window.__export")
        assert json.loads(exported) == {"keys": [entry]}, exported
        assert cdp.eval("window.__name") == "hardware-pr-gate.json"
        node = cdp.call("DOM.getDocument")["root"]["nodeId"]
        node = cdp.call("DOM.querySelector", {"nodeId": node, "selector": "#import-file"})["nodeId"]

        def import_file(content: str) -> tuple[str, list[str]]:
            f = work / "import.json"
            f.write_text(content)
            cdp.eval("document.getElementById('status').textContent = ''")
            cdp.call("DOM.setFileInputFiles", {"nodeId": node, "files": [str(f)]})
            text = cdp.wait_for("document.getElementById('status').textContent")
            return text, cdp.eval("chrome.storage.local.get('keys').then(r => (r.keys || []).map(k => k.kid))")

        cdp.eval("chrome.storage.local.set({ keys: [] })")
        for bad in ("{", '{"keys": []}', json.dumps({**entry, "rp_id": "example.com"}), json.dumps({**entry, "kid": "x"}),
                    json.dumps({"keys": [entry, {"reviewer": "x"}]})):
            text, kids = import_file(bad)
            assert "Imported" not in text and kids == [], (bad[:60], text, kids)
        assert import_file(exported) == ("Imported 1 key.", [entry["kid"]])
        assert import_file(exported) == ("Imported 1 key.", [entry["kid"]]), "duplicate key"
        # Two keys: the last one signs, and "Use for signing" changes that.
        cdp.eval("chrome.storage.local.get('keys').then(r => chrome.storage.local.set({ keys: [...r.keys, { ...r.keys[0], kid: 'other' }] }))")
        cdp.wait_for("document.querySelectorAll('.key').length === 2")
        cdp.eval("[...document.querySelectorAll('button')].find(b => b.textContent === 'Use for signing').click()")
        cdp.wait_for(f"document.querySelectorAll('.key')[1]?.textContent.includes({json.dumps(entry['kid'])})")
        assert cdp.eval("chrome.storage.local.get('keys').then(r => r.keys.map(k => k.kid))") == ["other", entry["kid"]]
        cdp.eval(f"chrome.storage.local.set({{ keys: [{json.dumps(entry)}] }})")
        print("export / import / choose key: ok")

        # 2c. Asking for the key at once is the default. Off for the rest of this
        # test, which clicks the page's button; e2e_side_panel.py covers "on".
        assert cdp.eval("document.getElementById('auto-sign').checked"), "auto-sign must be on by default"
        cdp.eval("document.getElementById('auto-sign').click()")
        cdp.wait_for("chrome.storage.local.get('autoSign').then(r => r.autoSign === false)")

        def approve_in_sign_tab(expect_repo: str, expect_head: str) -> None:
            """The extension opened the sign tab: act as the human."""
            seen = {t["targetId"] for t in done_tabs}
            tab = find_target(cdp, lambda t: t["type"] == "page" and "#sign=" in t["url"] and t["targetId"] not in seen)
            done_tabs.append(tab)
            attach(cdp, tab["targetId"])
            cdp.call("Page.enable")
            aid = add_authenticator()
            cdp.call("WebAuthn.addCredential", {"authenticatorId": aid, "credential": cred})
            cdp.wait_for("document.readyState === 'complete' && !document.getElementById('sign').hidden")
            shown = cdp.eval("document.getElementById('sign-table').innerText")
            assert expect_repo in shown and expect_head in shown, shown
            time.sleep(0.5)
            assert cdp.eval("document.getElementById('status').hidden"), "signing started although auto-sign is off"
            cdp.eval("document.getElementById('btn-sign').click()")

        def real_click(selector: str) -> None:
            """Mouse input: the extension ignores clicks made by page scripts."""
            cdp.eval(f"document.querySelector({json.dumps(selector)}).scrollIntoView()")
            x, y = cdp.eval(f"(r => [r.x + r.width / 2, r.y + r.height / 2])(document.querySelector({json.dumps(selector)}).getBoundingClientRect())")
            for kind in ("mousePressed", "mouseReleased"):
                cdp.call("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1})

        done_tabs: list[dict] = []
        keys = load_trusted_keys({"keys": [entry]})
        ok = True

        # 3a. Classic page: the inline button sits right below the message box.
        gh = cdp.call("Target.createTarget", {"url": f"{origin}/{REPO}/pull/7/"}, session=False)["targetId"]
        attach(cdp, gh)
        cdp.wait_for("!!document.querySelector('#merge_message_field + .ypg-inline-sign')")
        cdp.eval("document.querySelector('.ypg-inline-sign').click()")
        time.sleep(0.5)
        assert not cdp.eval("document.querySelector('.ypg-inline-sign').disabled"), "a scripted click started signing"
        real_click(".ypg-inline-sign")
        approve_in_sign_tab(REPO, HEAD)
        attach(cdp, gh)
        body = cdp.wait_for("(v => v.includes('Review-Signature:') && v)(document.getElementById('merge_message_field').value)", timeout=20)
        res = verify_message(f"Merge pull request #7\n\n{body}\n", keys, Policy(), Expected(repository=REPO, head_sha=HEAD))
        print("classic inline button:", res.ok, res.errors)
        ok &= res.ok

        # 3b. New UI: nothing is added until the dialog with the message field is
        # open. The dialog is closed while signing: the signature must be
        # inserted into "Extended description" when it is opened again.
        gh8 = cdp.call("Target.createTarget", {"url": f"{origin}/{REPO}/pull/8/"}, session=False)["targetId"]
        attach(cdp, gh8)
        cdp.wait_for("document.readyState === 'complete'")
        time.sleep(1)
        assert cdp.eval("[...document.body.children].map(e => e.id || e.tagName).join()") == "merge,root,SCRIPT", "HTML added without a merge field"
        cdp.eval("document.getElementById('merge').click()")
        cdp.wait_for("!!document.querySelector('.ypg-inline-sign')")
        real_click(".ypg-inline-sign")
        cdp.eval("document.getElementById('root').replaceChildren()")
        approve_in_sign_tab(REPO, HEAD8)
        attach(cdp, gh8)
        cdp.wait_for("!!sessionStorage.getItem('ypg:pending:%s#8')" % REPO, timeout=20)
        cdp.eval("document.getElementById('merge').click()")
        body8 = cdp.wait_for(
            "(t => t && t.value.includes('Review-Signature:') && t.value)(document.querySelector('[role=dialog] textarea'))", timeout=10)
        assert body8.startswith("Second PR"), body8[:40]
        assert cdp.eval("!!document.querySelector('[role=dialog] [data-component=FormControl] + .ypg-inline-sign')"), "inline button missing in dialog"
        res8 = verify_message(f"Merge pull request #8\n\n{body8}\n", keys, Policy(), Expected(repository=REPO, head_sha=HEAD8))
        print("new UI dialog auto-fill:", res8.ok, res8.errors)
        print("extended description:\n" + "\n".join(l[:100] for l in body8.splitlines()))
        ok &= res8.ok

        # 3c. Re-opening the dialog must not duplicate the signature.
        cdp.eval("document.getElementById('merge').click()")
        sig_count = "document.querySelector('[role=dialog] textarea').value.split('Review-Signature:').length - 1"
        cdp.wait_for(f"({sig_count}) >= 1", timeout=10)
        time.sleep(2.5)  # background-tab timers run ~1/s: give a duplicate time to appear
        count = cdp.eval(sig_count)
        print("signatures after re-open:", count)
        ok &= count == 1

        # 4. Side panel: sidepanel.html frames the sign page (cross-origin
        # WebAuthn). Headless Chrome has no side panel UI, so open the panel
        # page as a tab; the request is routed to it with via:"panel".
        attach(cdp, opts)
        cdp.eval(
            "window.__res = null; chrome.runtime.sendMessage({type:'sign', via:'panel', repo:%r, pr:9, headSha:%r})"
            ".then(r => window.__res = r)" % (REPO, HEAD), await_promise=False)
        opts_tab = cdp.eval("chrome.tabs.getCurrent().then(t => t.id)")
        panel = cdp.call("Target.createTarget", {"url": f"chrome-extension://{ext_id}/sidepanel.html?tab={opts_tab}"}, session=False)["targetId"]
        attach(cdp, panel)
        aid = add_authenticator()
        cdp.call("WebAuthn.addCredential", {"authenticatorId": aid, "credential": cred})
        if blocked:
            popup = find_target(cdp, lambda t: t["type"] == "page" and "#sign=" in t["url"]
                                and t["targetId"] not in {d["targetId"] for d in done_tabs}, timeout=15)
            done_tabs.append(popup)
            attach(cdp, popup["targetId"])
            aid = add_authenticator()
            cdp.call("WebAuthn.addCredential", {"authenticatorId": aid, "credential": cred})
            cdp.wait_for("document.readyState === 'complete' && !document.getElementById('sign').hidden && !document.body.classList.contains('embedded')")
            print("side panel blocked by CSP -> fell back to popup window")
        else:
            frame = find_target(cdp, lambda t: t["type"] == "iframe" and "#sign=" in t["url"])
            attach(cdp, frame["targetId"])
            cdp.wait_for("document.readyState === 'complete' && !document.getElementById('sign').hidden && document.body.classList.contains('embedded')")
        cdp.eval("document.getElementById('btn-sign').click()")
        attach(cdp, opts)
        res9 = cdp.wait_for("window.__res", timeout=20)
        assert "trailers" in res9, res9
        m9 = f"Merge pull request #9\n\n{res9['trailers']}\n"
        strict = verify_message(m9, keys, Policy(), Expected(repository=REPO, head_sha=HEAD))
        allowed = verify_message(m9, keys, Policy(allowed_top_origins=[ext_origin]), Expected(repository=REPO, head_sha=HEAD))
        if blocked:  # popup = top-level, not cross-origin: valid without allowed_top_origins
            print("popup fallback signature valid:", strict.ok)
            ok &= strict.ok
        else:
            print("side panel: rejected without allowed_top_origins:", not strict.ok, "| accepted with it:", allowed.ok)
            ok &= (not strict.ok) and allowed.ok

        print("EXTENSION E2E PASSED" if ok else "EXTENSION E2E FAILED")
        return 0 if ok else 1
    finally:
        cdp.close()
        srv.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
