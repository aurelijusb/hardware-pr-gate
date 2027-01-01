#!/usr/bin/env python3
"""End-to-end test: real register page + real Chrome WebAuthn stack + verifier.

Chrome's DevTools *virtual authenticator* stands in for the YubiKey, so the
page code (credential creation, JWK export, assertion, token assembly) runs
exactly as in production. The resulting commit trailers are then verified with
the Python verifier.

    python3 tests/e2e_browser.py [--chrome /usr/bin/google-chrome]

Dependency-free: talks to Chrome over --remote-debugging-pipe.
"""

from __future__ import annotations

import argparse
import base64
import functools
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verifier"))
from yubikey_pr_gate.core import Expected, Policy, load_trusted_keys, verify_message  # noqa: E402

REPO = "aurelijusb/youbikey-pr-gate"
HEAD = "b0b92c0551e6c45244adef2d17ded952746f087c"
# A YubiKey without and with a PIN set (the second one supports PRF).
TOUCH_KEY = {"protocol": "ctap2", "transport": "usb", "hasResidentKey": False, "hasUserVerification": False,
             "isUserVerified": False, "automaticPresenceSimulation": True}
PIN_KEY = {**TOUCH_KEY, "ctap2Version": "ctap2_1", "hasUserVerification": True, "isUserVerified": True, "hasPrf": True}


class Cdp:
    def __init__(self, chrome: str, profile: str):
        r1, w1 = os.pipe()  # we write -> chrome fd 3
        r2, w2 = os.pipe()  # chrome fd 4 -> we read

        # Move the child ends out of the 3/4 range first, then dup2 into 3 and 4
        # (CPython closes non-``pass_fds`` descriptors *after* preexec_fn runs).
        hi_r, hi_w = os.dup(r1) + 100, os.dup(w2) + 100
        os.dup2(r1, hi_r)
        os.dup2(w2, hi_w)

        def child_fds():
            os.dup2(hi_r, 3)
            os.dup2(hi_w, 4)

        self.proc = subprocess.Popen(
            [chrome, "--headless=new", "--remote-debugging-pipe", f"--user-data-dir={profile}",
             "--no-first-run", "--no-default-browser-check", "--disable-gpu", "about:blank"],
            preexec_fn=child_fds, pass_fds=(3, 4), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for fd in (r1, w2, hi_r, hi_w):
            os.close(fd)
        self.w = os.fdopen(w1, "wb", buffering=0)
        self.r = os.fdopen(r2, "rb", buffering=0)
        self.buf = b""
        self.next_id = 0
        self.session: str | None = None

    def _read_msg(self) -> dict:
        while b"\0" not in self.buf:
            chunk = self.r.read(65536)
            if not chunk:
                raise RuntimeError("chrome closed the pipe")
            self.buf += chunk
        raw, self.buf = self.buf.split(b"\0", 1)
        return json.loads(raw)

    def call(self, method: str, params: dict | None = None, session: bool = True) -> dict:
        self.next_id += 1
        msg = {"id": self.next_id, "method": method, "params": params or {}}
        if session and self.session:
            msg["sessionId"] = self.session
        self.w.write(json.dumps(msg).encode() + b"\0")
        while True:
            resp = self._read_msg()
            if resp.get("id") == self.next_id:
                if "error" in resp:
                    raise RuntimeError(f"{method}: {resp['error']}")
                return resp["result"]

    def eval(self, expr: str, await_promise: bool = True):
        res = self.call("Runtime.evaluate", {"expression": expr, "awaitPromise": await_promise, "returnByValue": True})
        if "exceptionDetails" in res:
            raise RuntimeError(json.dumps(res["exceptionDetails"])[:500])
        return res["result"].get("value")

    def wait_for(self, expr: str, timeout: float = 15):
        end = time.time() + timeout
        while time.time() < end:
            v = self.eval(expr)
            if v:
                return v
            time.sleep(0.2)
        raise TimeoutError(f"timed out waiting for {expr}; status={self.eval('document.getElementById(\"status\")?.textContent')}")

    def goto(self, url: str):
        self.call("Page.navigate", {"url": url})
        self.wait_for("document.readyState === 'complete' && !!document.getElementById('btn-register')")

    def close(self):
        self.proc.terminate()
        self.proc.wait(5)


def serve(directory: Path, frame_ancestors: list[str] | None = None, page: Path = ROOT / "register-page/index.html") -> tuple[http.server.ThreadingHTTPServer, int]:
    sys.path.insert(0, str(ROOT / "register-page"))
    import importlib

    security_headers = importlib.import_module("print-csp").headers(frame_ancestors, page)

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):  # noqa: D401 - silence access log
            pass

        def do_GET(self):
            if "/pull/" not in self.path:
                time.sleep(srv.page_delay)
            super().do_GET()

        def end_headers(self):
            # Serve HTML with the production CSP so hash drift breaks the test.
            path = self.path.split("?")[0].split("#")[0]
            if path.endswith(("/", ".html")) and "/pull/" not in path:  # not on mock GitHub pages
                for k, v in security_headers.items():
                    self.send_header(k, v)
            super().end_headers()

    handler = functools.partial(Quiet, directory=str(directory))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.page_delay = 0  # seconds; lets a test attach its virtual key before the page runs
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def check(cdp: Cdp, url: str, origin: str, pin: bool) -> bool:
    # 1. Register
    cdp.call("Page.navigate", {"url": "about:blank"})
    cdp.goto(url + "?reviewer=e2e-reviewer")
    assert cdp.eval("document.getElementById('require-pin').checked") is False, "PIN must be opt-in"
    if pin:
        cdp.eval("document.getElementById('require-pin').click()")
    cdp.eval("document.getElementById('btn-register').click()")
    entry = json.loads(cdp.wait_for("document.getElementById('trusted-entry').textContent"))
    print("registered:", entry["reviewer"], entry["kid"], entry["rp_id"], entry["origins"], "PQ" if "pq" in entry else "touch")
    assert entry["rp_id"] == "localhost" and entry["origins"] == [origin], entry
    assert (entry.get("uv"), "pq" in entry) == (("required", True) if pin else (None, False)), entry

    # 2. Sign (the extension would build this request)
    req = {"id": "e2e-1", "repo": REPO, "pr": 42, "head_sha": HEAD, "reviewer": entry["reviewer"],
           "kid": entry["kid"], "jwk": entry["jwk"], "credential_id": entry["credential_id"],
           "aud": "yubikey-pr-gate", "uv": entry.get("uv", "discouraged"), **({"pq_kid": entry["pq"]["kid"]} if pin else {})}

    def sign(**change) -> None:
        frag = base64.urlsafe_b64encode(json.dumps({**req, **change}).encode()).rstrip(b"=").decode()
        cdp.call("Page.navigate", {"url": "about:blank"})
        cdp.goto(f"{url}#sign={frag}")
        time.sleep(0.5)
        assert cdp.eval("document.getElementById('status').hidden"), "a link alone must not start signing"
        cdp.eval("document.getElementById('btn-sign').click()")

    if pin:
        sign(pq_kid="A" * 43)
        cdp.wait_for("document.getElementById('status').textContent.includes('is not the registered one')")
        assert not cdp.eval("document.getElementById('trailers').value")
    sign()
    trailers = cdp.wait_for("document.getElementById('trailers').value")
    print("trailers:\n" + "\n".join(line[:100] + ("…" if len(line) > 100 else "") for line in trailers.splitlines()))

    # 3. Verify with the Python gate
    message = f"Merge pull request #42 from feature/x\n\nDo the thing\n\n{trailers}\n"
    keys = load_trusted_keys({"keys": [entry]})
    policy = Policy(require_user_verification=pin)
    res = verify_message(message, keys, policy, Expected(repository=REPO, head_sha=HEAD), require_pq=pin)
    sig = res.signatures[0]
    print("ok:", res.ok, "PIN:", sig.user_verified, "ML-DSA:", sig.pq_verified, res.errors, sig.errors)
    bad = verify_message(message, keys, policy, Expected(repository=REPO, head_sha="0" * 40), require_pq=pin)
    assert not bad.ok, "verification must fail for another head SHA"
    return res.ok and (sig.user_verified, sig.pq_verified) == (pin, pin)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium") or "/opt/pw-browsers/chromium")
    args = ap.parse_args()

    srv, port = serve(ROOT / "register-page")
    origin = f"http://localhost:{port}"  # localhost is a secure context; RP ID = "localhost"
    url = f"{origin}/index.html"
    profile = tempfile.mkdtemp(prefix="ypg-e2e-")
    cdp = Cdp(args.chrome, profile)
    try:
        target = cdp.call("Target.createTarget", {"url": "about:blank"}, session=False)["targetId"]
        cdp.session = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True}, session=False)["sessionId"]
        cdp.call("Page.enable")
        cdp.call("WebAuthn.enable")
        for pin in (False, True):
            aid = cdp.call("WebAuthn.addVirtualAuthenticator", {"options": PIN_KEY if pin else TOUCH_KEY})["authenticatorId"]
            if not check(cdp, url, origin, pin):
                print("E2E FAILED")
                return 1
            cdp.call("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": aid})
        print("E2E PASSED")
        return 0
    finally:
        cdp.close()
        srv.shutdown()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
