#!/usr/bin/env bash
set -Eeuo pipefail

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf '[iroka-migrate] %s\n' "$*"; }

[[ "${IROKA_MIGRATION_TARGET:-}" == "isolated-neon-test" ]] || die "Refusing to run: IROKA_MIGRATION_TARGET must equal isolated-neon-test."
: "${IROKA_TEST_DATABASE_URL:?Set the isolated Neon test branch connection URL.}"
: "${IROKA_TEST_DATABASE_HOST:?Set the exact direct hostname of the isolated Neon test branch.}"
: "${IROKA_TEST_DATABASE_NAME:?Set the expected database name.}"
: "${IROKA_SOURCE_COMMIT:?Set the exact 40-character source commit SHA.}"

[[ "$IROKA_SOURCE_COMMIT" =~ ^[0-9a-fA-F]{40}$ ]] || die "IROKA_SOURCE_COMMIT must be a full 40-character SHA."
[[ "$IROKA_TEST_DATABASE_HOST" != *"-pooler."* ]] || die "Expected host must be a direct Neon endpoint."
[[ "$IROKA_TEST_DATABASE_URL" != *"-pooler."* ]] || die "Pooled Neon URLs are not accepted."
command -v psql >/dev/null 2>&1 || die "psql is required."
command -v git >/dev/null 2>&1 || die "git is required to verify the frozen Git blob manifest."
command -v python3 >/dev/null 2>&1 || die "python3 is required to validate the connection URL."

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

manifest="crates/iroka-g05-memory/migrations/postgres/MANIFEST.git-blob-sha1"
[[ -f "$manifest" ]] || die "Missing migration manifest: $manifest"
git hash-object --stdin </dev/null >/dev/null 2>&1 || die "Git object hashing is unavailable."

actual_host="$(IROKA_TEST_DATABASE_URL="$IROKA_TEST_DATABASE_URL" python3 -c 'import os,sys,urllib.parse; u=urllib.parse.urlparse(os.environ["IROKA_TEST_DATABASE_URL"]); print(u.hostname or "")')"
actual_db="$(IROKA_TEST_DATABASE_URL="$IROKA_TEST_DATABASE_URL" python3 -c 'import os,urllib.parse; u=urllib.parse.urlparse(os.environ["IROKA_TEST_DATABASE_URL"]); print((u.path or "").lstrip("/"))')"
sslmode="$(IROKA_TEST_DATABASE_URL="$IROKA_TEST_DATABASE_URL" python3 -c 'import os,urllib.parse; print(urllib.parse.parse_qs(urllib.parse.urlparse(os.environ["IROKA_TEST_DATABASE_URL"]).query).get("sslmode", [""])[0])')"

[[ "$actual_host" == "$IROKA_TEST_DATABASE_HOST" ]] || die "Connection hostname does not match IROKA_TEST_DATABASE_HOST."
[[ "$actual_db" == "$IROKA_TEST_DATABASE_NAME" ]] || die "Connection database does not match IROKA_TEST_DATABASE_NAME."
[[ "$sslmode" == "verify-full" ]] || die "Require sslmode=verify-full for the isolated Neon endpoint."

connected_db="$(psql "$IROKA_TEST_DATABASE_URL" -X --no-psqlrc -v ON_ERROR_STOP=1 -Atqc 'SELECT current_database()')"
[[ "$connected_db" == "$IROKA_TEST_DATABASE_NAME" ]] || die "Connected database identity does not match the configured isolated test database."

# Frozen source inventory. These are Git blob object IDs, not mutable branch names.
declare -a versions=("0001" "0002" "0003" "0004")
declare -a names=(
  "0001_shared_g05_g11.sql"
  "0002_g02_authority.sql"
  "0003_g02_owner_key_registry.sql"
  "0004_g05_episodic_consent.sql"
)
declare -a blobs=(
  "6120de29d0a0e498a8c18c8513563863b41df214"
  "c6d492d8b0f006265d2ccd109a8dc871096bc586"
  "97ee7440123b1beac5b6fc1d3b252c367b0a84ac"
  "6fb0301b2156b145f63d44791a3bb1a9a588a216"
)

expected_manifest="$(printf '%s  %s\n' \
  "${blobs[0]}" "crates/iroka-g05-memory/migrations/postgres/${names[0]}" \
  "${blobs[1]}" "crates/iroka-g05-memory/migrations/postgres/${names[1]}" \
  "${blobs[2]}" "crates/iroka-g05-memory/migrations/postgres/${names[2]}" \
  "${blobs[3]}" "crates/iroka-g05-memory/migrations/postgres/${names[3]}")"
actual_manifest="$(cat "$manifest")"
[[ "$actual_manifest" == "$expected_manifest" ]] || die "Manifest differs from the frozen four-migration source inventory."

for i in "${!versions[@]}"; do
  file="crates/iroka-g05-memory/migrations/postgres/${names[$i]}"
  [[ -f "$file" ]] || die "Missing migration file: $file"
  actual_blob="$(git hash-object "$file")"
  [[ "$actual_blob" == "${blobs[$i]}" ]] || die "Git blob checksum mismatch for $file."
done

info "Source manifest verified: four frozen migration blobs."
info "Target hostname and database identity inputs validated; password/URL will not be printed."

tmp_sql="$(mktemp)"
trap 'rm -f "$tmp_sql"' EXIT

cat >"$tmp_sql" <<'PSQL'
\set ON_ERROR_STOP on
SELECT pg_advisory_lock(77305110);
DO $clean_start$
DECLARE
  ledger_exists boolean;
  public_object_count integer;
BEGIN
  ledger_exists := to_regclass('public.iroka_migration_ledger') IS NOT NULL;
  IF NOT ledger_exists THEN
    SELECT count(*) INTO public_object_count
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r','p','v','m','S','f')
      AND c.relname <> 'iroka_migration_ledger'
      AND c.relname NOT LIKE 'pg_%';
    IF public_object_count <> 0 THEN
      RAISE EXCEPTION 'Refusing clean bootstrap: public schema already contains % relation objects and no IROKA migration ledger', public_object_count;
    END IF;
  END IF;
END;
$clean_start$;
DO $bootstrap$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_roles
    WHERE rolname = current_user
      AND rolcanlogin = true
      AND rolsuper = false
      AND rolcreaterole = true
      AND rolcreatedb = false
      AND rolbypassrls = false
  ) THEN
    RAISE EXCEPTION 'Migration login must be non-superuser with CREATEROLE on the isolated test branch';
  END IF;
END;
$bootstrap$;
CREATE TABLE IF NOT EXISTS public.iroka_migration_ledger (
  version text PRIMARY KEY,
  migration_name text NOT NULL UNIQUE,
  checksum_git_blob_sha1 char(40) NOT NULL CHECK (checksum_git_blob_sha1 ~ '^[0-9a-f]{40}$'),
  source_commit char(40) NOT NULL CHECK (source_commit ~ '^[0-9a-fA-F]{40}$'),
  applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON public.iroka_migration_ledger FROM PUBLIC;
DO $ledger_check$
DECLARE
  owner_name text;
  column_count integer;
BEGIN
  SELECT tableowner INTO owner_name
  FROM pg_tables WHERE schemaname='public' AND tablename='iroka_migration_ledger';
  IF owner_name IS DISTINCT FROM current_user THEN
    RAISE EXCEPTION 'Migration ledger must be owned by the current migration login';
  END IF;
  SELECT count(*) INTO column_count
  FROM pg_attribute
  WHERE attrelid='public.iroka_migration_ledger'::regclass
    AND attnum > 0 AND NOT attisdropped
    AND attname = ANY(ARRAY['version','migration_name','checksum_git_blob_sha1','source_commit','applied_at']);
  IF column_count <> 5 THEN
    RAISE EXCEPTION 'Existing migration ledger has an unexpected column layout';
  END IF;
END;
$ledger_check$;
PSQL

for i in "${!versions[@]}"; do
  version="${versions[$i]}"
  name="${names[$i]}"
  blob="${blobs[$i]}"
  file="crates/iroka-g05-memory/migrations/postgres/$name"
  cat >>"$tmp_sql" <<PSQL
DO \$guard\$
BEGIN
  IF EXISTS (
    SELECT 1 FROM public.iroka_migration_ledger
    WHERE version = '$version'
      AND (migration_name <> '$name' OR checksum_git_blob_sha1 <> '$blob')
  ) THEN
    RAISE EXCEPTION 'Migration $version is already recorded with a different name or checksum';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.iroka_migration_ledger
    WHERE migration_name = '$name' AND version <> '$version'
  ) THEN
    RAISE EXCEPTION 'Migration $name is already recorded under a different version';
  END IF;
END;
\$guard\$;
SELECT CASE WHEN EXISTS (SELECT 1 FROM public.iroka_migration_ledger WHERE version='$version' AND checksum_git_blob_sha1='$blob') THEN 'true' ELSE 'false' END AS already_applied \\gset
\\if :already_applied
\\echo 'Skipping already-applied migration $version ($name)'
\\else
\\echo 'Applying migration $version ($name)'
\\i '$file'
INSERT INTO public.iroka_migration_ledger
  (version, migration_name, checksum_git_blob_sha1, source_commit)
VALUES
  ('$version', '$name', '$blob', '$IROKA_SOURCE_COMMIT');
\\endif
PSQL
done

cat >>"$tmp_sql" <<'PSQL'
DO $verify$
DECLARE
  expected text[] := ARRAY[
    'g05_memory_records',
    'g05_memory_g11_outbox',
    'g11_memory_audit_events',
    'g11_memory_audit_head',
    'g11_memory_receipts',
    'g11_signed_checkpoints',
    'g02_owner_commands',
    'g02_policy_snapshots',
    'g02_policy_heads',
    'g02_policy_revocations',
    'g02_emergency_stop',
    'g02_tenant_memberships',
    'g02_authority_outbox',
    'g02_owner_key_registry_versions',
    'g02_owner_keys',
    'g02_owner_key_revocations',
    'g05_episodic_consents'
  ];
  missing text[];
  ledger_count integer;
BEGIN
  SELECT array_agg(t.name) INTO missing
  FROM unnest(expected) AS t(name)
  WHERE to_regclass('public.' || t.name) IS NULL;
  IF missing IS NOT NULL THEN
    RAISE EXCEPTION 'Required application tables missing: %', array_to_string(missing, ', ');
  END IF;
  SELECT count(*) INTO ledger_count
  FROM public.iroka_migration_ledger
  WHERE version = ANY(ARRAY['0001','0002','0003','0004']);
  IF ledger_count <> 4 THEN
    RAISE EXCEPTION 'Expected exactly four recorded baseline migrations, found %', ledger_count;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='iroka_g05_runtime' AND rolcanlogin=false)
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='iroka_g02_authority_writer' AND rolcanlogin=false) THEN
    RAISE EXCEPTION 'Expected G05 runtime and G02 authority writer NOLOGIN roles are missing or misconfigured';
  END IF;
END;
$verify$;
SELECT version, migration_name, checksum_git_blob_sha1, source_commit, applied_at
FROM public.iroka_migration_ledger
WHERE version = ANY(ARRAY['0001','0002','0003','0004'])
ORDER BY version;
SELECT pg_advisory_unlock(77305110);
PSQL

psql "$IROKA_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 --no-psqlrc -f "$tmp_sql"
info "Clean-install/reconciliation completed on the explicitly configured isolated Neon test endpoint."
info "No production endpoint is configured or used by this runner."
