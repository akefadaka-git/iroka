#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEST="${1:?usage: build-site.sh DESTINATION SOURCE_SHA}"
SOURCE_SHA="${2:?usage: build-site.sh DESTINATION SOURCE_SHA}"

if [[ ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "SOURCE_SHA must be a full 40-character Git commit SHA" >&2
  exit 2
fi

mkdir -p "$DEST"
if find "$DEST" -mindepth 1 -print -quit | grep -q .; then
  echo "Destination must be empty: $DEST" >&2
  exit 2
fi

while IFS= read -r relative_path || [[ -n "$relative_path" ]]; do
  [[ -z "$relative_path" || "$relative_path" == \\#* ]] && continue
  case "$relative_path" in
    /*|*..*|*\\*) echo "Unsafe path in site allowlist: $relative_path" >&2; exit 2 ;;
  esac
  case "$relative_path" in
    *.sql|*.env|*.pem|*.key|*README*|*test*|*target/*)
      echo "Non-public path in site allowlist: $relative_path" >&2
      exit 2
      ;;
  esac
  source_file="$ROOT/web/$relative_path"
  if [[ ! -f "$source_file" || -L "$source_file" ]]; then
    echo "Missing or symlinked public file: web/$relative_path" >&2
    exit 1
  fi
  install -D -m 0644 "$source_file" "$DEST/$relative_path"
done < "$ROOT/deploy/plesk/site-files.txt"

cat > "$DEST/BUILD-MANIFEST.txt" <<EOF
product=IROKA
profile=plesk-static-site
source_sha=$SOURCE_SHA
api_included=false
secrets_included=false
EOF

# Fail closed if the output contains anything outside the explicit public manifest.
expected_count="$(grep -Ev '^[[:space:]]*(#|$)' "$ROOT/deploy/plesk/site-files.txt" | wc -l | tr -d ' ')"
actual_count="$(find "$DEST" -type f | wc -l | tr -d ' ')"
if [[ "$actual_count" -ne $((expected_count + 1)) ]]; then
  echo "Unexpected file count in Plesk site output: expected $((expected_count + 1)), got $actual_count" >&2
  exit 1
fi
if find "$DEST" -type f | grep -E '(^|/)(\.git|tests?|migrations?|target|node_modules)(/|$)|(^|/)\.env|\.(sql|pem|key)$' >/dev/null; then
  echo "Sensitive or non-public content found in Plesk site output" >&2
  exit 1
fi
