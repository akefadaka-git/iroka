import pathlib
import subprocess
import tempfile
import unittest
from html.parser import HTMLParser

ROOT = pathlib.Path(__file__).resolve().parents[2]
WEB = ROOT / "web"

class SiteParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = []
        self.ids = set()
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        for key in ("src", "href"):
            value = attrs.get(key, "")
            if value.startswith("/assets/"):
                self.assets.append(value.lstrip("/"))

class IrokaPleskTests(unittest.TestCase):
    def test_entry_document_and_assets_exist(self):
        parser = SiteParser()
        html = (WEB / "index.html").read_text(encoding="utf-8")
        parser.feed(html)
        self.assertIn("main", parser.ids)
        for asset in ("assets/iroka.css", "assets/iroka.js", "assets/app-shell.js", "assets/app-shell.css"):
            self.assertIn(asset, parser.assets)
            self.assertTrue((WEB / asset).is_file(), asset)

    def test_frontend_keeps_w1_api_contract(self):
        js = (WEB / "assets/iroka.js").read_text(encoding="utf-8")
        for route in ("/signin", "/change-password", "/workspace", "/dashboard", "/chat", "/admin", "/profile", "/settings", "/status", "/security", "/developer"):
            self.assertIn(f'"{route}"', js)
        for endpoint in ("/v1/auth/login", "/v1/auth/change-password", "/v1/me", "/v1/admin/overview", "/v1/conversations"):
            self.assertIn(endpoint, js)
        self.assertIn("provider_not_configured", js)
        shell = (WEB / "assets/app-shell.js").read_text(encoding="utf-8")
        self.assertIn("/v1/auth/logout", shell)
        self.assertIn('makeNavItem("Overview", "/dashboard"', shell)
        self.assertIn('makeNavItem("AI Chat", "/chat"', shell)
        self.assertIn("user.role", shell)

    def test_php_runtime_is_native_mysql_and_keeps_security_contract(self):
        api = (ROOT / "api/index.php").read_text(encoding="utf-8")
        for item in ("PDO", "mysql:", "PDO::MYSQL_ATTR_SSL_CA", "PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT",
                     "database_tls_not_active", "mysql_8_0_32_required", "PASSWORD_ARGON2ID", "token_digest", "require_origin",
                     "owner_permission_required", "provider_not_configured"):
            self.assertIn(item, api)
        self.assertNotIn("pgsql:", api.lower())
        self.assertNotIn("postgres", api.lower())
        schema = (ROOT / "migrations/0001_initial.php").read_text(encoding="utf-8")
        self.assertIn("ENGINE=InnoDB", schema)
        self.assertIn("owner_guard", schema)
        self.assertIn("users_single_owner_unique", schema)
        self.assertIn("iroka_users_owner_insert_guard", schema)
        self.assertIn("iroka_users_owner_update_guard", schema)
        self.assertIn("BINARY(32)", schema)
        self.assertIn("schema_migrations", (ROOT / "bin/migrate.php").read_text(encoding="utf-8"))
        self.assertIn("Africa/Addis_Ababa", api)
        workflow = (ROOT / ".github/workflows/iroka-w1-api.yml").read_text(encoding="utf-8")
        self.assertIn("image: mysql:8.0.32", workflow)
        self.assertNotIn("postgres", workflow.lower())
        for doc in (ROOT / "services/iroka-api/README.md", ROOT / "deploy/plesk/README.md"):
            self.assertNotIn("postgres", doc.read_text(encoding="utf-8").lower())

    def test_plesk_allowlist_builds_complete_php_site_without_secrets(self):
        manifest = (ROOT / "deploy/plesk/site-files.txt").read_text(encoding="utf-8").splitlines()
        allowed = {line.strip() for line in manifest if line.strip() and not line.lstrip().startswith("#")}
        expected = {
            "index.html", ".htaccess", "assets/app-shell.css", "assets/app-shell.js",
            "assets/iroka.css", "assets/iroka.js", "api/index.php", "api/.htaccess",
            "bin/.htaccess", "bin/migrate.php", "bin/bootstrap-owner.php",
            "migrations/.htaccess", "migrations/0001_initial.php",
        }
        self.assertEqual(allowed, expected)
        with tempfile.TemporaryDirectory() as temp:
            output = pathlib.Path(temp) / "site"
            subprocess.run(
                ["bash", str(ROOT / "deploy/plesk/build-site.sh"), str(output), "a" * 40],
                cwd=ROOT, check=True, capture_output=True, text=True,
            )
            actual = {str(path.relative_to(output)) for path in output.rglob("*") if path.is_file()}
            self.assertEqual(actual, allowed | {"BUILD-MANIFEST.txt"})
            build_manifest = (output / "BUILD-MANIFEST.txt").read_text(encoding="utf-8")
            self.assertIn("source_sha=" + "a" * 40, build_manifest)
            self.assertIn("api_runtime=php-8.3", build_manifest)
            self.assertIn("database=mysql-8.0.32", build_manifest)
            self.assertIn("api_included=true", build_manifest)
            self.assertFalse(any(path.suffix in {".sql", ".pem", ".key", ".env"} for path in output.rglob("*") if path.is_file()))
            self.assertFalse((output / "tests").exists())
            self.assertFalse((output / "services").exists())

    def test_plesk_rewrite_and_private_source_guards(self):
        rules = (WEB / ".htaccess").read_text(encoding="utf-8")
        self.assertIn("RewriteRule ^(?:v1|health)(?:/|$) api/index.php", rules)
        self.assertNotIn("R=503", rules)
        self.assertIn("Content-Security-Policy", rules)
        self.assertIn("Strict-Transport-Security", rules)
        for path in ("api/.htaccess", "bin/.htaccess", "migrations/.htaccess"):
            self.assertIn("Require all denied", (ROOT / path).read_text(encoding="utf-8"))

    def test_runtime_grants_are_table_and_column_scoped(self):
        grants = (ROOT / "deploy/mysql-runtime-grants.sql").read_text(encoding="utf-8")
        self.assertIn("GRANT SELECT, INSERT ON", grants)
        self.assertIn("GRANT UPDATE (password_hash,must_change_password,updated_at,`role`,status)", grants)
        self.assertIn("GRANT UPDATE (revoked_at)", grants)
        self.assertIn("schema_migrations is intentionally not granted", grants)
        self.assertNotIn("GRANT ALL", grants.upper())

if __name__ == "__main__":
    unittest.main()
