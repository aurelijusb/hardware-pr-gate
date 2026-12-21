#!/usr/bin/env python3
"""Upload and publish a built extension zip to the Chrome Web Store (API v2).

    python3 extension/publish.py dist/aurelijus.banelis.lt.zip [--no-publish]

Environment (GitHub Actions secrets / variables):
  CWS_CLIENT_ID, CWS_CLIENT_SECRET, CWS_REFRESH_TOKEN   OAuth client + refresh token
  CWS_PUBLISHER_ID                                      Dashboard > Publisher > Settings
  CWS_EXTENSION_ID                                      32-char item id (from the first,
                                                        manual dashboard upload)

The API cannot create items: the first version is uploaded by hand in the
Developer Dashboard (see store/README.md). Every later version only needs a
bumped extension/version.txt. Publishing keeps the visibility set in the
dashboard (Unlisted), and each version goes through Web Store review.
Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

API = "https://chromewebstore.googleapis.com"
TOKEN_URL = "https://oauth2.googleapis.com/token"
IN_PROGRESS = {"IN_PROGRESS", "UPLOAD_IN_PROGRESS"}  # the docs use both spellings


class PublishError(Exception):
    pass


def _request(method: str, url: str, *, data: bytes | None = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    req = urllib.request.Request(url, method=method, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=120) as res:
            body = res.read()
    except urllib.error.HTTPError as exc:
        raise PublishError(f"{method} {url} -> HTTP {exc.code}: {exc.read().decode(errors='replace')[:2000]}") from exc
    return json.loads(body or b"{}")


def access_token(env: dict[str, str]) -> str:
    form = urllib.parse.urlencode({
        "client_id": env["CWS_CLIENT_ID"],
        "client_secret": env["CWS_CLIENT_SECRET"],
        "refresh_token": env["CWS_REFRESH_TOKEN"],
        "grant_type": "refresh_token",
    }).encode()
    tok = _request("POST", TOKEN_URL, data=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
    if "access_token" not in tok:
        raise PublishError(f"no access_token in token response: {tok}")
    return tok["access_token"]


def publish(zip_path: str, env: dict[str, str], *, do_publish: bool = True, poll_seconds: float = 5, timeout: float = 300) -> dict[str, Any]:
    name = f"publishers/{env['CWS_PUBLISHER_ID']}/items/{env['CWS_EXTENSION_ID']}"
    auth = {"Authorization": f"Bearer {access_token(env)}"}

    with open(zip_path, "rb") as fh:
        up = _request("POST", f"{API}/upload/v2/{name}:upload", data=fh.read(),
                      headers={**auth, "Content-Type": "application/zip"})
    print("upload:", json.dumps(up))
    state = up.get("uploadState")
    deadline = time.monotonic() + timeout
    while state in IN_PROGRESS:
        if time.monotonic() > deadline:
            raise PublishError("upload still processing after timeout")
        time.sleep(poll_seconds)
        state = _request("GET", f"{API}/v2/{name}:fetchStatus", headers=auth).get("lastAsyncUploadState")
        print("upload state:", state)
    if state != "SUCCEEDED":
        raise PublishError(f"upload failed: {state} (did you bump extension/version.txt?)")

    if not do_publish:
        return up
    pub = _request("POST", f"{API}/v2/{name}:publish", data=b"{}",
                   headers={**auth, "Content-Type": "application/json"})
    print("publish:", json.dumps(pub))
    if pub.get("state") in ("REJECTED", "CANCELLED"):
        raise PublishError(f"publish state {pub['state']}")
    for w in (pub.get("warningInfo") or {}).get("warnings", []):
        print(f"::warning::Web Store: {w.get('reason')}: {w.get('description')}")
    return pub


REQUIRED = ("CWS_CLIENT_ID", "CWS_CLIENT_SECRET", "CWS_REFRESH_TOKEN", "CWS_PUBLISHER_ID", "CWS_EXTENSION_ID")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("zip")
    ap.add_argument("--no-publish", action="store_true", help="upload only (draft)")
    a = ap.parse_args()
    missing = [k for k in REQUIRED if not os.environ.get(k)]
    if missing:
        print(f"::notice::Chrome Web Store publishing not configured (missing {', '.join(missing)}); skipping.")
        return 0
    try:
        res = publish(a.zip, dict(os.environ), do_publish=not a.no_publish)
    except PublishError as exc:
        print(f"::error::{exc}")
        return 1
    print("submitted:", res.get("state", "uploaded"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
