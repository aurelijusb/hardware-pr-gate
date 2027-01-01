"""AWS Lambda gate: GitHub ``push`` webhook -> verify -> commit status.

Deploy behind a Lambda Function URL (or API Gateway) and register it as a
GitHub webhook (content type ``application/json``, event ``push``, secret set).
The function sets a ``yubikey-pr-gate`` commit status on the pushed head; make
your deploy pipeline / environment protection require that status.

Trust configuration (trusted-keys.json, policy.json) is bundled *with the
function*, not read from the repository: changing who may approve requires a
Lambda deploy, which is a separate trust boundary from merging a PR.

Environment:
  GITHUB_WEBHOOK_SECRET  webhook HMAC secret (use Secrets Manager in production)
  GITHUB_TOKEN           token with "Commit statuses: write" + "Contents: read"
  PROTECTED_BRANCH       default "main"
  MAX_COMMITS            safety cap for one push, default 50

Limitation vs. the CLI: the REST API cannot cheaply recompute a merge, so the
"evil merge" tree check is skipped here (policy.verify_merge_tree is ignored).
Run the CLI in CI as well if you need it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import urllib.request
from datetime import datetime
from pathlib import Path

from yubikey_pr_gate.core import Expected, Policy, load_trusted_keys, verify_message

HERE = Path(__file__).resolve().parent
KEYS = load_trusted_keys(json.loads((HERE / "trusted-keys.json").read_text()))
POLICY = Policy.from_dict(json.loads((HERE / "policy.json").read_text()))
API = "https://api.github.com"


def _gh(method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(
        API + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "yubikey-pr-gate",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as res:
        return json.loads(res.read() or b"{}")


def check_commit(repo: str, sha: str) -> tuple[bool, str]:
    c = _gh("GET", f"/repos/{repo}/commits/{sha}")
    files = [f["filename"] for f in c.get("files", [])]
    if not POLICY.protected(files):
        return True, f"{sha[:7]}: no protected paths"
    parents = [p["sha"] for p in c["parents"]]
    if POLICY.binding == "merge-parent" and len(parents) != 2:
        return False, f"{sha[:7]}: protected change not landed via a PR merge commit"
    commit_time = int(datetime.fromisoformat(c["commit"]["committer"]["date"].replace("Z", "+00:00")).timestamp())
    policy, require_pq = POLICY.for_files(files)
    res = verify_message(
        c["commit"]["message"],
        KEYS,
        policy,
        Expected(repository=repo, head_sha=parents[1] if len(parents) == 2 else None, commit_time=commit_time),
        require_pq=require_pq,
    )
    if res.ok:
        return True, f"{sha[:7]}: approved by {', '.join(res.reviewers)}"
    details = res.errors + [e for s in res.signatures for e in s.errors]
    return False, f"{sha[:7]}: " + "; ".join(details)[:300]


def first_parent_chain(repo: str, before: str, after: str, limit: int) -> list[str]:
    chain, sha = [], after
    while sha and sha != before and len(chain) < limit:
        chain.append(sha)
        parents = _gh("GET", f"/repos/{repo}/commits/{sha}")["parents"]
        sha = parents[0]["sha"] if parents else None
    if sha and sha != before:
        raise RuntimeError(f"push contains more than {limit} first-parent commits")
    return list(reversed(chain))


def lambda_handler(event: dict, _context: object) -> dict:
    body = event.get("body") or ""
    raw = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode()
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    mac = "sha256=" + hmac.new(os.environ["GITHUB_WEBHOOK_SECRET"].encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, headers.get("x-hub-signature-256", "")):
        return {"statusCode": 401, "body": "bad signature"}
    if headers.get("x-github-event") != "push":
        return {"statusCode": 204, "body": ""}

    push = json.loads(raw)
    branch = os.environ.get("PROTECTED_BRANCH", "main")
    if push.get("ref") != f"refs/heads/{branch}" or push.get("deleted"):
        return {"statusCode": 204, "body": ""}
    repo = push["repository"]["full_name"]
    if POLICY.repository and POLICY.repository.lower() != repo.lower():
        return {"statusCode": 403, "body": "repository not covered by this gate"}
    after = push["after"]

    try:
        before = push["before"] if not push.get("created") else None
        shas = first_parent_chain(repo, before or "", after, int(os.environ.get("MAX_COMMITS", "50")))
        results = [check_commit(repo, s) for s in shas]
        ok = all(r[0] for r in results)
        failed = [msg for good, msg in results if not good]
        summary = ("all protected changes carry hardware review signatures" if ok else failed[0])[:140]
    except Exception as exc:  # fail closed
        ok, results, summary = False, [], f"gate error: {exc}"[:140]

    _gh("POST", f"/repos/{repo}/statuses/{after}", {
        "state": "success" if ok else "failure",
        "context": "yubikey-pr-gate",
        "description": summary,
    })
    print(json.dumps({"repo": repo, "after": after, "ok": ok, "results": results}))
    return {"statusCode": 200, "body": json.dumps({"ok": ok, "summary": summary})}
