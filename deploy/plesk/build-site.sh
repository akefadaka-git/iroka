#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
DEST="${1:?usage: build-site.sh DESTINATION SOURCE_SHA}"
SOURCE_SHA="${2:?usage: build-site.sh DESTINATION SOURCE_SHA}"
if [[ ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]; then echo "SOURCE_SHA must be a full 40-character Git commit SHA" >&2; exit 2; fi
mkdir -p "$DEST"
DEST_REAL="$(cd "$DEST" && pwd -P)"
case "$DEST_REAL/" in "$ROOT/"*) echo "Destination must be outside the source repository" >&2; exit 2 ;; esac
if find "$DEST_REAL" -mindepth 1 -print -quit | grep -q .; then echo "Destination must be empty: $DEST_REAL" >&2; exit 2; fi
while IFS= read -r relative_path || [[ -n "$relative_path" ]]; do
 [[ -z "$relative_path" || "$relative_path" == \#* ]] && continue
 case "$relative_path" in /*|*..*|*\\*) echo "Unsafe path in site allowlist: $relative_path" >&2; exit 2 ;; esac
 case "$relative_path" in *.sql|*.env|*.pem|*.key|*README*|*test*|*target/*|*Cargo.toml*|*Cargo.lock*) echo "Non-public path in site allowlist: $relative_path" >&2; exit 2 ;; esac
 source_file="$ROOT/$relative_path"
 target_path="$relative_path"
 case "$relative_path" in index.html|.htaccess|assets/*) source_file="$ROOT/web/$relative_path" ;; esac
 if [[ ! -f "$source_file" || -L "$source_file" ]]; then echo "Missing or symlinked public file: $relative_path" >&2; exit 1; fi
 install -D -m 0644 "$source_file" "$DEST_REAL/$target_path"
done < "$ROOT/deploy/plesk/site-files.txt"
cat > "$DEST_REAL/BUILD-MANIFEST.txt" <<EOF
product=IROKA
profile=plesk-php83-mysql
source_sha=$SOURCE_SHA
api_runtime=php-8.3
database=mysql-8.0.16+
api_included=true
secrets_included=false
EOF
expected_count="$(grep -Ev '^[[:space:]]*(#|$)' "$ROOT/deploy/plesk/site-files.txt" | wc -l | tr -d ' ')"
actual_count="$(find "$DEST_REAL" -type f | wc -l | tr -d ' ')"
if [[ "$actual_count" -ne $((expected_count + 1)) ]]; then echo "Unexpected file count: expected $((expected_count + 1)), got $actual_count" >&2; exit 1; fi
if find "$DEST_REAL" -type f | grep -E '(^|/)(\.git|tests?|target|node_modules)(/|$)|(^|/)\.env|\.(pem|key)$' >/dev/null; then echo "Sensitive or non-public content found" >&2; exit 1; fi
if find "$DEST_REAL" -type f -name '*.php' | grep -vE '/(api/index|bin/migrate|bin/bootstrap-owner|migrations/0001_initial)\.php$' >/dev/null; then echo "Unexpected PHP file in Plesk output" >&2; exit 1; fi
