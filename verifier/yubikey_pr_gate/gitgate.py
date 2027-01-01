"""Git integration: verify merge commits and gate a push range."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable

from .core import (
    Expected,
    GateError,
    MessageResult,
    Policy,
    TrustedKey,
    load_trusted_keys,
    verify_message,
)

# (parent_sha) -> (trusted keys, policy). Lets the trust configuration be read
# from the commit *before* the change, so a PR cannot approve itself by adding
# its own key to trusted-keys.json.
ConfigLoader = Callable[[str | None], tuple[dict[str, TrustedKey], Policy]]


def git(*args: str, cwd: str | None = None) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, encoding="utf-8", errors="replace"
    ).stdout


@dataclass
class CommitResult:
    sha: str
    subject: str
    protected: bool
    ok: bool
    errors: list[str] = field(default_factory=list)
    message_result: MessageResult | None = None
    protected_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha": self.sha,
            "subject": self.subject,
            "protected": self.protected,
            "protected_files": self.protected_files,
            "ok": self.ok,
            "errors": self.errors,
            "review": self.message_result.to_dict() if self.message_result else None,
        }


def changed_files(sha: str, parent: str | None, cwd: str | None = None) -> list[str]:
    # -z: without it git quotes names with non-ASCII or control characters
    # ("static/js/\\304\\205.js"), and they would escape protected_paths.
    if parent is None:
        out = git("ls-tree", "-r", "-z", "--name-only", sha, cwd=cwd)
    else:
        out = git("diff", "-z", "--name-only", "--no-renames", parent, sha, cwd=cwd)
    return [name for name in out.split("\0") if name]


def git_config_loader(keys_path: str, policy_path: str, cwd: str | None = None) -> ConfigLoader:
    """Load trust configuration as it was committed in the parent revision."""

    def load(parent: str | None) -> tuple[dict[str, TrustedKey], Policy]:
        if parent is None:
            raise GateError("root commit has no parent to take the trust configuration from")
        try:
            keys = json.loads(git("show", f"{parent}:{keys_path}", cwd=cwd))
            policy = json.loads(git("show", f"{parent}:{policy_path}", cwd=cwd))
        except subprocess.CalledProcessError as exc:
            raise GateError(
                f"trust configuration missing in parent {parent[:12]} ({keys_path}, {policy_path}); "
                "bootstrap it with --config-source file"
            ) from exc
        return load_trusted_keys(keys), Policy.from_dict(policy)

    return load


def verify_commit(
    rev: str,
    keys: dict[str, TrustedKey] | None,
    policy: Policy | None,
    repository: str | None = None,
    expected_head_sha: str | None = None,
    force: bool = False,
    cwd: str | None = None,
    config_loader: ConfigLoader | None = None,
) -> CommitResult:
    """Verify one commit (normally a PR merge commit on the protected branch).

    Pass either ``keys`` + ``policy`` (fixed configuration, e.g. bundled with a
    Lambda) or ``config_loader`` (configuration read from the first parent).
    ``force`` verifies even when no protected path changed.
    """
    sha = git("rev-parse", "--verify", f"{rev}^{{commit}}", cwd=cwd).strip()
    raw = git("show", "-s", "--format=%P%n%ct%n%T%n%B", sha, cwd=cwd)
    parents_line, ctime, tree, message = raw.split("\n", 3)
    parents = parents_line.split()
    subject = message.splitlines()[0] if message else ""
    if config_loader is not None:
        try:
            keys, policy = config_loader(parents[0] if parents else None)
        except GateError as exc:
            return CommitResult(sha, subject, True, False, errors=[str(exc)])
    assert keys is not None and policy is not None

    files = changed_files(sha, parents[0] if parents else None, cwd=cwd)
    protected_files = policy.protected(files)
    level, require_pq = policy.for_files(files)
    result = CommitResult(sha, subject, bool(protected_files), True, protected_files=protected_files)
    if not protected_files and not force:
        return result

    errors = result.errors
    head = expected_head_sha
    if policy.binding == "merge-parent":
        if len(parents) != 2:
            errors.append(
                f"commit has {len(parents)} parent(s); protected changes must land via a "
                "two-parent PR merge commit (binding=merge-parent)"
            )
        else:
            head = head or parents[1]
            if head != parents[1]:
                errors.append("expected head SHA differs from the merge commit's second parent")
            if policy.verify_merge_tree:
                errors.extend(_check_merge_tree(parents[0], parents[1], tree, cwd))
    elif policy.binding == "expected" and not head:
        errors.append("binding=expected but no --expected-head-sha was provided")

    mr = verify_message(
        message,
        keys,
        level,
        Expected(repository=repository, head_sha=head, commit_time=int(ctime)),
        require_pq=require_pq,
    )
    result.message_result = mr
    errors.extend(mr.errors)
    for s in mr.signatures:
        if not s.ok:
            errors.extend(f"[{s.reviewer or s.kid}] {e}" for e in s.errors)
    result.ok = not errors
    return result


def _check_merge_tree(p1: str, p2: str, tree: str, cwd: str | None) -> list[str]:
    """Detect "evil merges": a merge whose tree is not the clean merge result."""
    proc = subprocess.run(
        ["git", "merge-tree", "--write-tree", p1, p2],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if proc.returncode == 1:
        return ["merge of the two parents conflicts; cannot prove the merge tree is untouched"]
    if proc.returncode != 0:
        return [f"git merge-tree failed (needs git >= 2.38): {proc.stderr.strip()}"]
    if proc.stdout.split()[0] != tree:
        return ["merge commit tree differs from the clean merge of its parents (evil merge?)"]
    return []


def adoption_range(keys_path: str, head: str = "HEAD", cwd: str | None = None) -> str:
    """``<adoption>..<head>``: everything after the commit that first added the trust config.

    Gating the whole history since adoption (instead of "the last push") means a
    failed, unsigned commit cannot slip through on a later deploy or a manual
    re-run. Deleting the config later does not move the anchor.
    """
    shas = git(
        "log", "--first-parent", "--diff-filter=A", "--format=%H", head, "--", keys_path, cwd=cwd
    ).split()
    if not shas:
        raise GateError(f"{keys_path} was never added on the first-parent history of {head}")
    return f"{shas[-1]}..{head}"


def gate_range(
    rev_range: str,
    keys: dict[str, TrustedKey] | None,
    policy: Policy | None,
    repository: str | None = None,
    cwd: str | None = None,
    config_loader: ConfigLoader | None = None,
) -> list[CommitResult]:
    """Check every first-parent commit in ``base..head``.

    Feature-branch commits arrive as the second parent of a merge, so only the
    first-parent chain of the protected branch is inspected.
    """
    shas = git("rev-list", "--first-parent", "--reverse", rev_range, cwd=cwd).split()
    return [
        verify_commit(s, keys, policy, repository=repository, cwd=cwd, config_loader=config_loader)
        for s in shas
    ]
