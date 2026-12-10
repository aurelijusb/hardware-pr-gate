#!/usr/bin/env bash
# Package the Lambda: handler + verifier (pure Python) + your trust config.
#   ./build.sh path/to/trusted-keys.json path/to/policy.json   -> lambda.zip
# Runtime: python3.12, handler: handler.lambda_handler
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
KEYS="${1:?trusted-keys.json}"; POLICY="${2:?policy.json}"
BUILD="$(mktemp -d)"; trap 'rm -rf "$BUILD"' EXIT
cp "$HERE/handler.py" "$BUILD/"
cp -r "$ROOT/verifier/yubikey_pr_gate" "$BUILD/"
cp "$KEYS" "$BUILD/trusted-keys.json"; cp "$POLICY" "$BUILD/policy.json"
find "$BUILD" -name __pycache__ -prune -exec rm -rf {} +
(cd "$BUILD" && zip -qr "$HERE/lambda.zip" .)
echo "wrote $HERE/lambda.zip"
