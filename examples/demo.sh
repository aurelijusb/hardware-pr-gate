#!/usr/bin/env bash
# Self-contained verification demo: builds a throw-away git repo, "signs" PR
# merges with a software test authenticator, and runs the gate on it.
#
#   ./examples/demo.sh
#
# Real deployments use a YubiKey through
# https://aurelijus.banelis.lt/tools/yubikey-pr-register/ (or your own host).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT/verifier:$ROOT/tests"
DEMO="$(mktemp -d)"
trap 'rm -rf "$DEMO"' EXIT
cd "$DEMO"
export GIT_AUTHOR_NAME=demo GIT_AUTHOR_EMAIL=demo@example.com GIT_COMMITTER_NAME=demo GIT_COMMITTER_EMAIL=demo@example.com

python3 - <<'PY'
import json, os, pathlib, pickle
from fake_authenticator import FakeKey
alice = FakeKey.generate("alice")
pathlib.Path("alice.key").write_bytes(pickle.dumps(alice))
cfg = pathlib.Path(".yubikey-pr-gate"); cfg.mkdir()
(cfg / "trusted-keys.json").write_text(json.dumps({"keys": [alice.trusted_entry()]}, indent=2))
(cfg / "policy.json").write_text(json.dumps({
    "repository": "demo/service", "protected_paths": [".yubikey-pr-gate/**", "infra/**"]}, indent=2))
PY

sign() {  # sign <pr> <head-sha>  -> prints trailers
  python3 -c "import pickle,sys; k=pickle.load(open('alice.key','rb')); print(k.trailers('demo/service', int(sys.argv[1]), sys.argv[2]))" "$1" "$2"
}
pr() {  # pr <number> <file> <signed: yes|no>
  git checkout -qb "pr-$1"; mkdir -p "$(dirname "$2")"; echo "change $1" > "$2"; git add "$2"; git commit -qm "PR $1: edit $2"
  local head; head=$(git rev-parse HEAD); git checkout -q main
  local body=""; [ "$3" = yes ] && body="$(sign "$1" "$head")"
  git merge --no-ff -q "pr-$1" -m "Merge pull request #$1 from demo/pr-$1" -m "$body"
}

git init -q -b main; echo "*.key" > .gitignore; git add .; git commit -qm "bootstrap trust config"
BASE=$(git rev-parse HEAD)
pr 1 src/app.py no          # unprotected path: no signature needed
pr 2 infra/main.tf yes      # protected + signed by trusted YubiKey
echo; echo "### Merge commit message of PR #2"; git log -1 --format=%B | cut -c1-110
echo "### gate $BASE..main (expect PASS)"
python3 -m yubikey_pr_gate --repo demo/service gate "$BASE..main"

pr 3 infra/prod.tf no       # protected but unsigned
echo; echo "### gate after an unsigned infra change (expect FAIL)"
if python3 -m yubikey_pr_gate --repo demo/service gate "$BASE..main"; then echo "unexpected pass"; exit 1; fi
echo; echo "demo OK"
