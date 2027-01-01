"""Command line entry point: ``python -m yubikey_pr_gate <command>``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from .core import (
    PUBLIC_KEY_TRAILER,
    SIGNATURE_TRAILER,
    STATEMENT_TRAILER,
    Expected,
    GateError,
    Policy,
    b64u_decode,
    extract_trailers,
    load_trusted_keys,
    verify_message,
    verify_statement,
)
from .gitgate import adoption_range, gate_range, git_config_loader, verify_commit


def _load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def detect_repository() -> str | None:
    """Best-effort ``owner/name`` of the repository being checked, from CI env."""
    if os.environ.get("GITHUB_REPOSITORY"):
        return os.environ["GITHUB_REPOSITORY"]
    user = os.environ.get("CIRCLE_PROJECT_USERNAME")
    name = os.environ.get("CIRCLE_PROJECT_REPONAME")
    if user and name:
        return f"{user}/{name}"
    return None


def _print(obj: Any, as_json: bool, human: str) -> None:
    print(json.dumps(obj, indent=2) if as_json else human)


def _fmt_sigs(sigs: list[Any]) -> str:
    lines = []
    for s in sigs:
        mark = "OK  " if s.ok else "FAIL"
        who = s.reviewer or s.kid
        pr = s.payload.get("pr")
        lines.append(f"  [{mark}] {who}  repo={s.payload.get('repo')} pr={pr} head={str(s.payload.get('head_sha'))[:12]}")
        lines.extend(f"         - {e}" for e in s.errors)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="yubikey-pr-gate", description=__doc__)
    ap.add_argument("--keys", default=os.environ.get("YPG_KEYS", ".yubikey-pr-gate/trusted-keys.json"))
    ap.add_argument("--policy", default=os.environ.get("YPG_POLICY", ".yubikey-pr-gate/policy.json"))
    ap.add_argument(
        "--config-source",
        choices=["git", "file"],
        default=os.environ.get("YPG_CONFIG_SOURCE", "git"),
        help="git (default): read --keys/--policy from the first parent of each verified commit, "
        "so a PR cannot trust its own key; file: read from the filesystem (central config, bootstrap)",
    )
    ap.add_argument("--repo", default=None, help="owner/name; auto-detected on CircleCI / GitHub Actions")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("verify-message", help="verify a commit message (file or stdin)")
    m.add_argument("file", nargs="?", default="-")
    m.add_argument("--head-sha", help="PR head SHA the signature must cover")
    m.add_argument("--pr", type=int)

    c = sub.add_parser("verify-commit", help="verify one merge commit")
    c.add_argument("rev", nargs="?", default="HEAD")
    c.add_argument("--expected-head-sha")
    c.add_argument("--force", action="store_true", help="verify even if no protected path changed")

    g = sub.add_parser("gate", help="verify all first-parent commits in BASE..HEAD")
    g.add_argument("range", nargs="?", help="BASE..HEAD (omit with --since-adoption)")
    g.add_argument(
        "--since-adoption",
        metavar="HEAD",
        nargs="?",
        const="HEAD",
        help="verify every first-parent commit after the one that first added --keys "
        "(the whole protected history; needs a full clone)",
    )

    t = sub.add_parser("verify-statement", help="verify a signed text decision; exit 0 only for a valid signed approval")
    t.add_argument("file", nargs="?", default="-")
    t.add_argument("--text-file", help="the exact text that was sent for signing; the signed text must equal it")
    t.add_argument("--max-age", type=int, default=3600, metavar="SECONDS", help="default: 3600")
    t.add_argument("--require-pq", action="store_true", help="also require a valid ML-DSA-65 signature")

    i = sub.add_parser("inspect", help="decode Review-* trailers without verifying")
    i.add_argument("file", nargs="?", default="-")

    args = ap.parse_args(argv)
    repo = args.repo or detect_repository()

    if args.cmd == "inspect":
        msg = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()
        out = []
        for tok in extract_trailers(msg, SIGNATURE_TRAILER) + extract_trailers(msg, STATEMENT_TRAILER):
            parts = tok.split(".")
            entry: dict[str, Any] = {"parts": len(parts)}
            try:
                entry["header"] = json.loads(b64u_decode(parts[0]))
                entry["payload"] = json.loads(b64u_decode(parts[1]))
                entry["clientData"] = json.loads(b64u_decode(parts[3]))
            except Exception as exc:  # noqa: BLE001 - best-effort decoder
                entry["error"] = str(exc)
            out.append(entry)
        keys = [json.loads(v) for v in extract_trailers(msg, PUBLIC_KEY_TRAILER)]
        print(json.dumps({"signatures": out, "public_keys": keys}, indent=2))
        return 0

    loader = None
    keys = policy = None
    if args.cmd not in ("verify-message", "verify-statement") and args.config_source == "git":
        loader = git_config_loader(args.keys, args.policy)
    else:
        try:
            keys = load_trusted_keys(_load_json(args.keys))
            policy = Policy.from_dict(_load_json(args.policy))
        except (OSError, GateError, KeyError, ValueError) as exc:
            print(f"configuration error: {exc}", file=sys.stderr)
            return 2

    if args.cmd == "verify-message":
        msg = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()
        res = verify_message(msg, keys, policy, Expected(repository=repo, head_sha=args.head_sha, pr=args.pr))
        status = "APPROVED" if res.ok else "REJECTED"
        _print(res.to_dict(), args.json, f"{status}: reviewers={res.reviewers}\n{_fmt_sigs(res.signatures)}\n" + "\n".join(res.errors))
        return 0 if res.ok else 1

    if args.cmd == "verify-statement":
        msg = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()
        want = open(args.text_file, encoding="utf-8").read() if args.text_file else None
        st = verify_statement(msg, keys, policy, want, args.max_age, require_pq=args.require_pq)
        decision = st.payload.get("decision")
        head = f"{'APPROVED' if decision == 'approve' else 'REJECTED'} by {st.reviewer}" if st.ok else "NOT VALID"
        human = "\n".join([head, *(f"  - {e}" for e in st.errors), *(["", str(st.payload["text"])] if st.ok else [])])
        _print(st.to_dict(), args.json, human)
        return 0 if st.ok and decision == "approve" else 1

    if args.cmd == "verify-commit":
        r = verify_commit(
            args.rev, keys, policy, repository=repo, expected_head_sha=args.expected_head_sha,
            force=args.force, config_loader=loader,
        )
        results = [r]
    else:
        if args.since_adoption:
            try:
                rev_range = adoption_range(args.keys, args.since_adoption)
            except GateError as exc:
                print(f"configuration error: {exc}", file=sys.stderr)
                return 2
        elif args.range:
            rev_range = args.range
        else:
            print("gate: give BASE..HEAD or --since-adoption", file=sys.stderr)
            return 2
        results = gate_range(rev_range, keys, policy, repository=repo, config_loader=loader)

    ok = all(r.ok for r in results)
    human = []
    for r in results:
        if not r.protected and r.message_result is None:
            human.append(f"skip  {r.sha[:12]} {r.subject}  (no protected paths)")
            continue
        human.append(f"{'pass' if r.ok else 'FAIL'}  {r.sha[:12]} {r.subject}")
        human.append(f"      protected: {', '.join(r.protected_files[:5])}{' ...' if len(r.protected_files) > 5 else ''}")
        if r.message_result and r.message_result.signatures:
            human.append(_fmt_sigs(r.message_result.signatures))
        human.extend(f"      ! {e}" for e in r.errors if not e.startswith("["))
    human.append("GATE PASSED" if ok else "GATE FAILED")
    _print({"ok": ok, "commits": [r.to_dict() for r in results]}, args.json, "\n".join(human))
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
