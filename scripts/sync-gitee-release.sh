#!/usr/bin/env bash
set -euo pipefail

# Mirrors a published GitHub Release (macOS DMG + Windows EXE/MSI/ZIP + CLI + SHA256SUMS)
# onto Gitee Releases (losertangxuesong/mavlt-backup) using GITEE_TOKEN at runtime.
# Usage: GITEE_TOKEN=<token> ./scripts/sync-gitee-release.sh v0.5.0

TAG="${1:-}"
if [[ -z "$TAG" ]]; then
  echo "Usage: GITEE_TOKEN=<token> $0 <tag>  (e.g. v0.5.0)" >&2
  exit 1
fi

if [[ -z "${GITEE_TOKEN:-}" ]]; then
  for env_file in "$HOME/.mavltbackup-release/tokens.env" "$HOME/.markvault-release/tokens.env"; do
    if [[ -f "$env_file" ]]; then
      # shellcheck disable=SC1090
      source "$env_file"
      break
    fi
  done
fi

if [[ -z "${GITEE_TOKEN:-}" ]]; then
  echo "Error: GITEE_TOKEN is not set. Export GITEE_TOKEN or configure ~/.mavltbackup-release/tokens.env (chmod 600)." >&2
  exit 1
fi

GH_REPO="loserkl/MavltBackup"
GITEE_OWNER="losertangxuesong"
GITEE_REPO="mavlt-backup"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> Fetching GitHub Release metadata for ${TAG}..."
curl -fsSL "https://api.github.com/repos/${GH_REPO}/releases/tags/${TAG}" -o "$TMP_DIR/gh_release.json"

RELEASE_NAME="$(node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); console.log(d.name || process.argv[2]);' "$TMP_DIR/gh_release.json" "$TAG")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); require("fs").writeFileSync(process.argv[2], d.body || "");' "$TMP_DIR/gh_release.json" "$TMP_DIR/body.md"

echo "==> Checking / creating Gitee Release ${TAG}..."
EXISTING_ID="$(curl -sS "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/tags/${TAG}?access_token=${GITEE_TOKEN}" | node -e 'try{const d=JSON.parse(require("fs").readFileSync(0,"utf8")); console.log(d&&d.id?d.id:"");}catch{console.log("");}')"

if [[ -n "$EXISTING_ID" ]]; then
  RELEASE_ID="$EXISTING_ID"
  echo "    Updating existing Gitee release id=${RELEASE_ID}..."
  curl -fsSL -X PATCH "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/${RELEASE_ID}" \
    -F "access_token=${GITEE_TOKEN}" \
    -F "tag_name=${TAG}" \
    -F "name=${RELEASE_NAME}" \
    -F "body=<${TMP_DIR}/body.md" >/dev/null
else
  echo "    Creating Gitee release ${TAG}..."
  RELEASE_ID="$(curl -fsSL -X POST "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases" \
    -F "access_token=${GITEE_TOKEN}" \
    -F "tag_name=${TAG}" \
    -F "target_commitish=main" \
    -F "name=${RELEASE_NAME}" \
    -F "body=<${TMP_DIR}/body.md" | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8")); if(!d.id) process.exit(1); console.log(d.id);')"
fi

echo "==> Downloading assets from GitHub and uploading to Gitee (id=${RELEASE_ID})..."
node -e '
const fs = require("fs");
const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
for (const a of d.assets || []) {
  if (a.size <= 100 * 1024 * 1024) {
    console.log(a.name + "\t" + a.browser_download_url);
  }
}
' "$TMP_DIR/gh_release.json" | while IFS=$'\t' read -r NAME URL; do
  echo "    -> ${NAME}"
  curl -fsSL "$URL" -o "$TMP_DIR/$NAME"
  curl -fsSL -X POST "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/${RELEASE_ID}/attach_files" \
    -F "access_token=${GITEE_TOKEN}" \
    -F "file=@${TMP_DIR}/${NAME}" >/dev/null
done

echo "==> Done! Live Gitee Release: https://gitee.com/${GITEE_OWNER}/${GITEE_REPO}/releases/tag/${TAG}"
