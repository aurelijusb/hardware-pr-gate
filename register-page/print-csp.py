#!/usr/bin/env python3
"""Print the HTTP security headers to serve with register-page/index.html
(or, with --page, sign-app/index.html).

The CSP pins the inline <script> and <style> by hash, so re-run this after
editing the page. ``frame-ancestors 'none'`` matters: a framed sign page could
be used to trick a reviewer into touching their key (clickjacking).

    python3 register-page/print-csp.py [--netlify /tools/yubikey-pr-register/*]
"""

import argparse
import base64
import hashlib
import re
from pathlib import Path

PAGE = Path(__file__).resolve().parent / "index.html"


def headers(frame_ancestors: list[str] | None = None, page: Path = PAGE) -> dict[str, str]:
    """Security headers. ``frame_ancestors``: origins allowed to frame the page
    (the extension's side panel, chrome-extension://<id>); default: nobody."""
    html = page.read_text(encoding="utf-8")
    h = lambda x: "'sha256-" + base64.b64encode(hashlib.sha256(x.encode()).digest()).decode() + "'"  # noqa: E731
    scripts = " ".join(h(s) for s in re.findall(r"<script>(.*?)</script>", html, re.S))
    styles = " ".join(h(s) for s in re.findall(r"<style>(.*?)</style>", html, re.S))
    csp = (
        f"default-src 'none'; script-src {scripts}; style-src {styles}; img-src 'self'; "
        f"connect-src 'none'; frame-ancestors {' '.join(frame_ancestors) if frame_ancestors else chr(39) + 'none' + chr(39)}; "
        "base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
    )
    if 'rel="manifest"' in html:
        csp += "; manifest-src 'self'"
    out = {"Content-Security-Policy": csp}
    if not frame_ancestors:
        out["X-Frame-Options"] = "DENY"  # legacy browsers; CSP frame-ancestors wins elsewhere
    return {
        **out,
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-cache",
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--netlify", metavar="PATH", help="print as a Netlify _headers block for PATH")
    ap.add_argument("--frame-ancestors", nargs="*", default=None, metavar="ORIGIN",
                    help="origins allowed to frame the page, e.g. chrome-extension://<extension id>")
    ap.add_argument("--page", type=Path, default=PAGE, help="page to hash (default: the register page)")
    a = ap.parse_args()
    if a.netlify:
        print(a.netlify)
    for k, v in headers(a.frame_ancestors, a.page).items():
        print(f"  {k}: {v}" if a.netlify else f"{k}: {v}")
