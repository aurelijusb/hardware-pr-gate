#!/usr/bin/env python3
"""Capture 1280x800 Chrome Web Store screenshots from the live register page.

    python3 store/screenshots.py [--url https://aurelijus.banelis.lt/tools/yubikey-pr-register/]

Uses headless Chrome, the DevTools virtual authenticator (no real key needed,
nothing is stored server-side) and the extension built for that page. Output:
store/screenshots/*.png (committed).
"""

from __future__ import annotations

import argparse
import base64
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "extension"))
import build as ext_build  # noqa: E402
import e2e_browser as eb  # noqa: E402

OUT = ROOT / "store" / "screenshots"
W, H = 1280, 800


def shot(cdp: eb.Cdp, name: str) -> None:
    time.sleep(0.4)
    data = cdp.call("Page.captureScreenshot", {"format": "png"})["data"]  # viewport = W x H
    (OUT / name).write_bytes(base64.b64decode(data))
    print("wrote", OUT / name)


def add_key(cdp: eb.Cdp, pin: bool) -> str:
    return cdp.call("WebAuthn.addVirtualAuthenticator", {"options": eb.PIN_KEY if pin else eb.TOUCH_KEY})["authenticatorId"]


def register(cdp: eb.Cdp, url: str, pin: bool) -> dict:
    cdp.goto(url + "?reviewer=aurelijusb")
    if pin:
        cdp.eval("document.getElementById('require-pin').click()")
    cdp.eval("document.getElementById('btn-register').click()")
    entry = json.loads(cdp.wait_for("document.getElementById('trusted-entry').textContent"))
    cdp.wait_for("!document.getElementById('ext-registered').hidden")
    return entry


def page(cdp: eb.Cdp, url: str) -> None:
    tid = cdp.call("Target.createTarget", {"url": "about:blank"}, session=False)["targetId"]
    cdp.session = cdp.call("Target.attachToTarget", {"targetId": tid, "flatten": True}, session=False)["sessionId"]
    cdp.call("Page.enable")
    cdp.call("Emulation.setDeviceMetricsOverride", {"width": W, "height": H, "deviceScaleFactor": 1, "mobile": False})
    cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": "light"}]})
    cdp.call("WebAuthn.enable")
    if url:
        cdp.call("Page.navigate", {"url": url})
        cdp.wait_for("document.readyState === 'complete'")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://aurelijus.banelis.lt/tools/yubikey-pr-register/")
    ap.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium"))
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="ypg-shots-"))
    cfg = work / "cfg.json"
    cfg.write_text(json.dumps({"registerUrl": a.url}))
    ext_dir = ext_build.build(ext_build.load_config(cfg), work / "dist", ext_build.VERSION_FILE.read_text().strip())

    orig = subprocess.Popen
    eb.subprocess.Popen = lambda cmd, **kw: orig([cmd[0], "--enable-unsafe-extension-debugging", "--hide-scrollbars", *cmd[1:]], **kw)  # type: ignore[assignment]
    cdp = eb.Cdp(a.chrome, str(work / "profile"))
    eb.subprocess.Popen = orig  # type: ignore[assignment]
    try:
        ext_id = cdp.call("Extensions.loadUnpacked", {"path": str(ext_dir)}, session=False)["id"]

        # 1. Register a touch-only key, then one with a PIN (result view)
        page(cdp, "")
        aid = add_key(cdp, pin=False)
        register(cdp, a.url, pin=False)
        cdp.call("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": aid})
        add_key(cdp, pin=True)
        entry = register(cdp, a.url, pin=True)
        assert "pq" in entry, "no ML-DSA-65 key"
        cdp.eval("window.scrollTo(0, document.querySelectorAll('#register h2')[1].offsetTop - 24)")
        shot(cdp, "1-register.png")

        # 2. Approve: what the reviewer sees before touching the key, then the result
        req = {"id": "shot", "repo": "aurelijusb/aws-spot-proxy", "pr": 16,
               "head_sha": "3f6c2a9e1d0b4c7a8e5f2d1c0b9a8f7e6d5c4b3a", "reviewer": entry["reviewer"],
               "kid": entry["kid"], "jwk": entry["jwk"], "credential_id": entry["credential_id"],
               "aud": "yubikey-pr-gate", "uv": "required", "pq_kid": entry["pq"]["kid"]}
        frag = base64.urlsafe_b64encode(json.dumps(req).encode()).rstrip(b"=").decode()
        cdp.call("Page.navigate", {"url": "about:blank"})  # same tab: the virtual key keeps its PRF secret
        cdp.call("Page.navigate", {"url": f"{a.url}#sign={frag}"})
        cdp.wait_for("document.readyState === 'complete' && !document.getElementById('sign').hidden")
        shot(cdp, "2-approve.png")
        cdp.eval("document.getElementById('btn-sign').click()")
        cdp.wait_for("document.getElementById('trailers').value")
        shot(cdp, "3-signed.png")

        # 3. Extension options with both keys; the key data is cut short so that the settings fit
        page(cdp, f"chrome-extension://{ext_id}/options.html")
        cdp.wait_for("location.protocol === 'chrome-extension:' && document.querySelectorAll('.key').length === 2")
        cdp.eval("document.body.style.maxWidth='860px'; document.body.style.margin='24px auto'; document.body.style.fontSize='15px';"
                 "document.querySelectorAll('.key pre').forEach((e) => { e.style.maxHeight = '118px'; })")
        shot(cdp, "4-extension.png")
        return 0
    finally:
        cdp.close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
