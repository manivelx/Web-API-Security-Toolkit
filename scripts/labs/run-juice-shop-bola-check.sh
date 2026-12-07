#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SCOPE_FILE="${WASP_SCOPE_FILE:-$ROOT/configs/active-lab.example.yaml}"
LAB_DATA_DIR="$ROOT/.wasp/labs/juice-shop-bola"
EVIDENCE_DIR="$LAB_DATA_DIR/evidence"
FINDINGS_DIR="$LAB_DATA_DIR/findings"
STAMP="$(date +%Y%m%d-%H%M%S)-${BASHPID}"
REPORT_BASE="$HOME/Downloads/wasp-juice-shop-bola-$STAMP"

mkdir -p "$HOME/Downloads"

if ! command -v go >/dev/null 2>&1; then
  echo "Go is required. Install the Go version specified by go.mod and retry." >&2
  exit 1
fi
if [[ ! -f "$SCOPE_FILE" ]]; then
  echo "Scope file not found: $SCOPE_FILE" >&2
  exit 1
fi

echo "WASP local Juice Shop BOLA comparison"
echo "Target is fixed to http://localhost:3000/rest/basket/<Account-A-basket-ID>"
echo "No ID enumeration or state-changing requests are performed."
echo
go run ./cmd/wasp scope validate --scope "$SCOPE_FILE"

read -r -p "Account A basket ID (digits only): " BASKET_ID
if [[ ! "$BASKET_ID" =~ ^[0-9]+$ ]]; then
  echo "Basket ID must contain digits only." >&2
  exit 1
fi

echo
echo "IMPORTANT: Account A must already show HTTP 200 for this exact basket URL in the browser Network panel."
echo "Copy the fresh Authorization token from that successful GET /rest/basket/<same-ID> request."
echo "Do not use a token from an old session, another account, or a different basket."
read -r -s -p "Account A raw Bearer token (input hidden): " WASP_OWNER_TOKEN
printf '\n'
read -r -s -p "Account B raw Bearer token (input hidden): " WASP_OTHER_TOKEN
printf '\n'

cleanup() {
  unset WASP_OWNER_TOKEN WASP_OTHER_TOKEN
}
trap cleanup EXIT

if [[ -z "$WASP_OWNER_TOKEN" || -z "$WASP_OTHER_TOKEN" ]]; then
  echo "Both tokens must be non-empty." >&2
  exit 1
fi
if [[ "$WASP_OWNER_TOKEN" == "$WASP_OTHER_TOKEN" ]]; then
  echo "The two account tokens must be different." >&2
  exit 1
fi
export WASP_OWNER_TOKEN WASP_OTHER_TOKEN

TARGET_URL="http://localhost:3000/rest/basket/$BASKET_ID"
echo
echo "Running exactly two sequential GET requests through WASP's scope-enforcing client."
echo "Tokens are not printed or written to reports."

go run ./cmd/wasp active compare-object \
  --scope "$SCOPE_FILE" \
  --url "$TARGET_URL" \
  --owner-token-env WASP_OWNER_TOKEN \
  --other-token-env WASP_OTHER_TOKEN \
  --evidence-dir "$EVIDENCE_DIR" \
  --findings-dir "$FINDINGS_DIR" \
  --confirm-authorized-lab

unset WASP_OWNER_TOKEN WASP_OTHER_TOKEN

go run ./cmd/wasp findings report --dir "$FINDINGS_DIR" --format markdown --out "$REPORT_BASE.md"
go run ./cmd/wasp findings report --dir "$FINDINGS_DIR" --format json --out "$REPORT_BASE.json"

echo
echo "===== RESULT SUMMARY ====="
go run ./cmd/wasp findings list --dir "$FINDINGS_DIR"
echo "Markdown report: $REPORT_BASE.md"
echo "JSON report:     $REPORT_BASE.json"
echo "Evidence directory: $EVIDENCE_DIR"
echo "Review the owner-to-basket mapping manually before treating any candidate as a vulnerability."
