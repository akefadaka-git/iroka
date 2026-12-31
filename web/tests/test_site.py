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

class WebFoundationTests(unittest.TestCase):
    def test_entry_document_and_assets_exist(self):
        parser = SiteParser()
        parser.feed((WEB / "index.html").read_text(encoding="utf-8"))
        self.assertIn("main", parser.ids)
        self.assertIn("assets/iroka.css", parser.assets)
        self.assertIn("assets/iroka.js", parser.assets)
        self.assertIn("assets/app-shell.js", parser.assets)
        self.assertIn("assets/admin-console.js", parser.assets)
        self.assertIn("assets/app-shell.css", parser.assets)
        self.assertNotIn(r"\n", (WEB / "index.html").read_text(encoding="utf-8"))
        for asset in parser.assets:
            self.assertTrue((WEB / asset).is_file(), asset)

    def test_routes_are_explicit_and_fail_closed(self):
        js = (WEB / "assets/iroka.js").read_text(encoding="utf-8")
        for route in ("/signin", "/change-password", "/workspace", "/dashboard", "/chat", "/admin", "/profile", "/settings", "/status", "/security", "/developer"):
            self.assertIn(f'"{route}"', js)
        self.assertIn('api("/v1/auth/login"', js)
        self.assertIn('api("/v1/me")', js)
        self.assertIn('api("/v1/admin/overview")', js)
        admin = (WEB / "assets/admin-console.js").read_text(encoding="utf-8")
        self.assertIn('api("/v1/admin/overview")', admin)
        self.assertIn('api("/v1/admin/users")', admin)
        self.assertIn("No arbitrary shell", admin)
        self.assertIn("NO SYNTHETIC SCORES", admin)
        self.assertIn("Agent Factory", admin) if "Agent Factory" in admin else self.assertIn("AGENT FACTORY", admin)
        self.assertIn('api("/v1/conversations")', js)
        self.assertIn("administrator permission", js.lower())
        shell = (WEB / "assets/app-shell.js").read_text(encoding="utf-8")
        self.assertIn('"/about"', shell)
        self.assertIn('"/dashboard"', shell)
        self.assertIn('"/chat"', shell)
        self.assertIn("app-sidebar", shell)
        self.assertIn("app-account-menu", shell)
        self.assertIn("aria-expanded", shell)
        self.assertIn("user.role", shell)
        self.assertIn("/profile", shell)
        self.assertIn("/settings", shell)
        self.assertIn("app-shell-footer", shell)
        self.assertIn('makeNavItem("Overview", "/dashboard"', shell)
        self.assertIn('makeNavItem("AI Chat", "/chat"', shell)
        self.assertIn("is-active", shell)
        self.assertIn("Enter to send", js)
        self.assertIn("Shift + Enter", js)
        self.assertIn("Find a conversation", js)
        self.assertIn("chat.enterToSend", js)
        self.assertIn("Save preferences", js)
        self.assertIn("Account profile", js)
        self.assertIn("provider_not_configured", js)
        self.assertIn("retained; try again", js)

    def test_handoff_uses_checked_out_source_sha(self):
        workflow = (ROOT / ".github" / "workflows" / "iroka-w1-api.yml").read_text(encoding="utf-8")
        self.assertIn('SOURCE_SHA="$(git rev-parse HEAD)"', workflow)
        self.assertIn("source_sha=%s", workflow)
        self.assertIn("github.event.pull_request.head.sha || github.sha", workflow)
        self.assertNotIn('"$' + '{GITHUB_SHA}"', workflow)
        self.assertIn("cp web/index.html web/.htaccess", workflow)
        self.assertIn("cp web/assets/app-shell.js", workflow)
        self.assertIn("cp web/assets/admin-console.js", workflow)
        self.assertIn('Unexpected test or bytecode files', workflow)
        self.assertIn('grep -Eqi "statically linked|static-pie linked"', workflow)
        self.assertIn("target=x86_64-unknown-linux-musl", workflow)
        self.assertIn("target/x86_64-unknown-linux-musl/release/iroka-api", workflow)
        self.assertIn("iroka-w1-plesk-linux-x86_64-musl-", workflow)
        self.assertIn("sha256sum -c", workflow)
        self.assertIn("migrations_included=true", workflow)
        self.assertIn("secrets_included=false", workflow)
        self.assertNotIn("iroka-w1-plesk-linux-x86_64-" + "$" + "{SOURCE_SHA}.tar.gz", workflow)

    def test_plesk_static_site_is_allowlisted_and_secret_free(self):
        manifest = (ROOT / "deploy" / "plesk" / "site-files.txt").read_text(encoding="utf-8").splitlines()
        allowed = {line.strip() for line in manifest if line.strip() and not line.lstrip().startswith("#")}
        self.assertEqual(allowed, {
            "index.html", ".htaccess", "assets/app-shell.css", "assets/app-shell.js", "assets/admin-console.js",
            "assets/iroka.css", "assets/iroka.js",
        })
        with tempfile.TemporaryDirectory() as temp:
            output = pathlib.Path(temp) / "site"
            subprocess.run(
                ["bash", str(ROOT / "deploy" / "plesk" / "build-site.sh"), str(output), "a" * 40],
                cwd=ROOT, check=True, capture_output=True, text=True,
            )
            actual = {str(path.relative_to(output)) for path in output.rglob("*") if path.is_file()}
            self.assertEqual(actual, allowed | {"BUILD-MANIFEST.txt"})
            manifest_text = (output / "BUILD-MANIFEST.txt").read_text(encoding="utf-8")
            self.assertIn("source_sha=" + "a" * 40, manifest_text)
            self.assertIn("api_included=false", manifest_text)
            self.assertFalse(any(path.suffix in {".sql", ".pem", ".key", ".env"} for path in output.rglob("*") if path.is_file()))
            self.assertFalse((output / "tests").exists())
            self.assertFalse((output / "services").exists())

    def test_runtime_database_grants_are_least_privilege(self):
        grants = (ROOT / "deploy" / "plesk" / "postgres-runtime-grants.sql").read_text(encoding="utf-8")
        self.assertIn("\\set ON_ERROR_STOP on", grants)
        self.assertIn("GRANT SELECT, INSERT, UPDATE ON TABLE users, sessions, conversations", grants)
        self.assertIn("GRANT SELECT, INSERT ON TABLE messages, audit_events, login_attempts", grants)
        self.assertIn("REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE audit_events, login_attempts", grants)
        self.assertIn('REVOKE CREATE ON SCHEMA public FROM PUBLIC', grants)
        self.assertIn('REVOKE CONNECT ON DATABASE :"database_name" FROM PUBLIC', grants)

    def test_static_hosting_security_and_fallback(self):
        rules = (WEB / ".htaccess").read_text(encoding="utf-8")
        self.assertIn("Options -Indexes", rules)
        self.assertIn("X-Content-Type-Options", rules)
        self.assertIn("Content-Security-Policy", rules)
        self.assertIn("Strict-Transport-Security", rules)
        self.assertIn("RewriteRule ^(?:v1|health)(?:/|$) - [R=503,L]", rules)
        self.assertIn("RewriteRule ^ index.html [L]", rules)

if __name__ == "__main__":
    unittest.main()
