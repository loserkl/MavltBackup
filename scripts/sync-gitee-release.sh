#!/usr/bin/env bash
set -euo pipefail

# Mirrors a published GitHub Release (macOS DMG + Windows EXE/MSI/ZIP + CLI + Hot Update + SHA256SUMS)
# onto Gitee Releases (losertangxuesong/mavlt-backup) using GITEE_TOKEN at runtime.
# Supports both GitHub API (with optional GITHUB_TOKEN) and rate-limit-free GitHub web fallback,
# as well as syncing from a pre-downloaded local artifacts directory (--artifacts-dir <dir>).
#
# Usage:
#   GITEE_TOKEN=<token> ./scripts/sync-gitee-release.sh v0.5.2
#   GITEE_TOKEN=<token> ./scripts/sync-gitee-release.sh v0.5.2 --artifacts-dir ./artifacts --notes-file ./release_notes.md

TAG="${1:-}"
if [[ -z "$TAG" ]]; then
  echo "Usage: GITEE_TOKEN=<token> $0 <tag> [--artifacts-dir <dir>] [--notes-file <file>]" >&2
  exit 1
fi
shift || true

ARTIFACTS_DIR=""
NOTES_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --artifacts-dir)
      ARTIFACTS_DIR="${2:-}"
      shift 2
      ;;
    --notes-file)
      NOTES_FILE="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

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

RELEASE_NAME="MarkBackup ${TAG}"
BODY_PATH="$TMP_DIR/body.md"
MANIFEST_PATH="$TMP_DIR/assets.tsv"
: > "$MANIFEST_PATH"

if [[ -n "$ARTIFACTS_DIR" ]]; then
  if [[ ! -d "$ARTIFACTS_DIR" ]]; then
    echo "Error: artifacts directory not found: $ARTIFACTS_DIR" >&2
    exit 1
  fi
  if [[ -n "$NOTES_FILE" && -f "$NOTES_FILE" ]]; then
    cp "$NOTES_FILE" "$BODY_PATH"
  else
    printf 'MarkBackup %s\n\nGitHub Release: https://github.com/%s/releases/tag/%s\n' "$TAG" "$GH_REPO" "$TAG" > "$BODY_PATH"
  fi
  for f in "$ARTIFACTS_DIR"/*; do
    [[ -f "$f" ]] || continue
    NAME="$(basename "$f")"
    SIZE="$(wc -c < "$f" | tr -d ' ')"
    if (( SIZE <= 100 * 1024 * 1024 )); then
      printf '%s\tLOCAL:%s\n' "$NAME" "$f" >> "$MANIFEST_PATH"
    else
      echo "    [skip >100MB] ${NAME} (${SIZE} bytes)"
    fi
  done
else
  echo "==> Fetching GitHub Release metadata for ${TAG}..."
  GH_AUTH_ARGS=()
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    GH_AUTH_ARGS=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi

  if curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 \
      -H "Accept: application/vnd.github+json" ${GH_AUTH_ARGS[@]+"${GH_AUTH_ARGS[@]}"} \
      "https://api.github.com/repos/${GH_REPO}/releases/tags/${TAG}" \
      -o "$TMP_DIR/gh_release.json" 2>/dev/null \
    && node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); process.exit(d && d.tag_name ? 0 : 1);' "$TMP_DIR/gh_release.json"; then
    RELEASE_NAME="$(node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); console.log(d.name || ("MarkBackup " + process.argv[2]));' "$TMP_DIR/gh_release.json" "$TAG")"
    node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); require("fs").writeFileSync(process.argv[2], d.body || "");' "$TMP_DIR/gh_release.json" "$BODY_PATH"
    node -e '
      const fs = require("fs");
      const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      for (const a of d.assets || []) {
        if (a.size <= 100 * 1024 * 1024) {
          console.log(a.name + "\t" + a.browser_download_url);
        }
      }
    ' "$TMP_DIR/gh_release.json" > "$MANIFEST_PATH"
  else
    echo "    GitHub API unavailable/rate-limited; falling back to public Release HTML..."
    curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 -A "Mozilla/5.0" \
      "https://github.com/${GH_REPO}/releases/expanded_assets/${TAG}" \
      -o "$TMP_DIR/expanded_assets.html"
    node -e '
      const fs = require("fs");
      const html = fs.readFileSync(process.argv[1], "utf8");
      const tag = process.argv[2];
      const repo = process.argv[3];
      const re = new RegExp(`/${repo.replace("/", "\\/")}/releases/download/${tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/([^"\\s<>]+)`, "g");
      const names = new Set();
      let m;
      while ((m = re.exec(html)) !== null) names.add(decodeURIComponent(m[1]));
      for (const name of [...names].sort()) {
        console.log(`${name}\thttps://github.com/${repo}/releases/download/${tag}/${encodeURIComponent(name)}`);
      }
    ' "$TMP_DIR/expanded_assets.html" "$TAG" "$GH_REPO" > "$MANIFEST_PATH"

    if [[ -n "$NOTES_FILE" && -f "$NOTES_FILE" ]]; then
      cp "$NOTES_FILE" "$BODY_PATH"
    elif [[ -f "CHANGELOG.md" ]]; then
      node -e '
        const fs = require("fs");
        const ver = process.argv[1].replace(/^v/, "");
        const md = fs.readFileSync("CHANGELOG.md", "utf8");
        const escaped = ver.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const m = md.match(new RegExp(`## \\[${escaped}\\][^\\n]*\\n([\\s\\S]*?)(?=\\n## \\[|$)`));
        const body = m ? m[1].trim() : `MarkBackup v${ver}`;
        const out = `${body}\n\n---\nGitHub 镜像与构建溯源：https://github.com/${process.argv[2]}/releases/tag/${process.argv[1]}\n`;
        fs.writeFileSync(process.argv[3], out);
      ' "$TAG" "$GH_REPO" "$BODY_PATH"
    else
      printf 'MarkBackup %s\n\nGitHub Release: https://github.com/%s/releases/tag/%s\n' "$TAG" "$GH_REPO" "$TAG" > "$BODY_PATH"
    fi
  fi
fi

ASSET_COUNT="$(wc -l < "$MANIFEST_PATH" | tr -d ' ')"
if (( ASSET_COUNT == 0 )); then
  echo "Error: No release assets discovered for ${TAG}." >&2
  exit 1
fi
echo "    Discovered ${ASSET_COUNT} assets to mirror."

echo "==> Checking / creating Gitee Release ${TAG}..."
CURL_AUTH_CFG="$TMP_DIR/curl_gitee_auth.cfg"
(umask 077 && printf 'header = "Authorization: Bearer %s"\n' "$GITEE_TOKEN" > "$CURL_AUTH_CFG")

curl -sS --retry 3 --retry-all-errors --retry-delay 2 -K "$CURL_AUTH_CFG" \
  "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/tags/${TAG}" \
  -o "$TMP_DIR/gitee_existing.json"

EXISTING_ID="$(node -e 'try{const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); console.log(d&&d.id?d.id:"");}catch{console.log("");}' "$TMP_DIR/gitee_existing.json")"

if [[ -n "$EXISTING_ID" ]]; then
  RELEASE_ID="$EXISTING_ID"
  echo "    Updating existing Gitee release id=${RELEASE_ID}..."
  curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 -K "$CURL_AUTH_CFG" -X PATCH \
    "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/${RELEASE_ID}" \
    -F "tag_name=${TAG}" \
    -F "name=${RELEASE_NAME}" \
    -F "body=<${BODY_PATH}" >/dev/null
else
  echo "    Creating Gitee release ${TAG}..."
  RELEASE_ID="$(curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 -K "$CURL_AUTH_CFG" -X POST \
    "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases" \
    -F "tag_name=${TAG}" \
    -F "target_commitish=main" \
    -F "name=${RELEASE_NAME}" \
    -F "body=<${BODY_PATH}" | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8")); if(!d||!d.id){console.error(d); process.exit(1);} console.log(d.id);')"
fi

# Fetch current attachment list so re-runs replace duplicate filenames cleanly instead of failing.
curl -sS --retry 3 --retry-all-errors --retry-delay 2 -K "$CURL_AUTH_CFG" \
  "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/${RELEASE_ID}/attach_files?per_page=100" \
  -o "$TMP_DIR/gitee_attachments.json"

# Download all remote assets first and verify against SHA256SUMS.txt if present
STAGE_DIR="$TMP_DIR/stage"
mkdir -p "$STAGE_DIR"
while IFS=$'\t' read -r NAME SRC; do
  [[ -n "$NAME" ]] || continue
  if [[ "$SRC" == LOCAL:* ]]; then
    ln -sf "${SRC#LOCAL:}" "$STAGE_DIR/$NAME"
  else
    echo "    [download] ${NAME}"
    curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 "$SRC" -o "$STAGE_DIR/$NAME"
  fi
done < "$MANIFEST_PATH"

if [[ -f "$STAGE_DIR/SHA256SUMS.txt" ]]; then
  echo "==> Verifying asset integrity against SHA256SUMS.txt..."
  (
    cd "$STAGE_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c --ignore-missing SHA256SUMS.txt
    elif command -v shasum >/dev/null 2>&1; then
      while read -r EXP FNAME; do
        [[ -n "$EXP" && -n "$FNAME" && -f "$FNAME" ]] || continue
        ACT="$(shasum -a 256 "$FNAME" | awk '{print $1}')"
        if [[ "$ACT" != "$EXP" ]]; then
          echo "SHA256 mismatch for $FNAME: expected $EXP, got $ACT" >&2
          exit 1
        fi
      done < SHA256SUMS.txt
    fi
  )
fi

echo "==> Uploading ${ASSET_COUNT} assets to Gitee Release (id=${RELEASE_ID})..."
while IFS=$'\t' read -r NAME SRC; do
  [[ -n "$NAME" ]] || continue
  FILE_PATH="$STAGE_DIR/$NAME"
  SIZE="$(wc -c < "$FILE_PATH" | tr -d ' ')"
  if (( SIZE > 100 * 1024 * 1024 )); then
    echo "    [skip >100MB] ${NAME} (${SIZE} bytes)"
    continue
  fi

  # Remove stale duplicate attachment with the same name if present.
  OLD_ATT_ID="$(node -e '
    try {
      const list = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
      const hit = Array.isArray(list) ? list.find((x) => x && x.name === process.argv[2]) : null;
      console.log(hit && hit.id ? hit.id : "");
    } catch { console.log(""); }
  ' "$TMP_DIR/gitee_attachments.json" "$NAME")"
  if [[ -n "$OLD_ATT_ID" ]]; then
    curl -fsSL --retry 2 -K "$CURL_AUTH_CFG" -X DELETE \
      "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/${RELEASE_ID}/attach_files/${OLD_ATT_ID}" >/dev/null
  fi

  echo "    [upload]   ${NAME} (${SIZE} bytes)"
  curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 -K "$CURL_AUTH_CFG" -X POST \
    "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/${RELEASE_ID}/attach_files" \
    -F "file=@${FILE_PATH}" >/dev/null
done < "$MANIFEST_PATH"

echo "==> Verifying live Gitee Release feed..."
curl -fsSL --retry 3 --retry-all-errors --retry-delay 2 \
  "https://gitee.com/api/v5/repos/${GITEE_OWNER}/${GITEE_REPO}/releases/tags/${TAG}" \
  -o "$TMP_DIR/gitee_verify.json"
node -e '
  const d = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const assets = (d && Array.isArray(d.assets)) ? d.assets : [];
  console.log(`    Verified Gitee tag=${d.tag_name}, assets=${assets.length}`);
  for (const a of assets) console.log(`      - ${a.name} -> ${a.browser_download_url}`);
' "$TMP_DIR/gitee_verify.json"

echo "==> Done! Live Gitee Release: https://gitee.com/${GITEE_OWNER}/${GITEE_REPO}/releases/tag/${TAG}"
