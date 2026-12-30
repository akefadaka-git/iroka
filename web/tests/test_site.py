import pathlib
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
        self.assertIn('api("/v1/conversations")', js)
        self.assertIn("administrator permission", js.lower())
        shell = (WEB / "assets/app-shell.js").read_text(encoding="utf-8")
        self.assertIn('"/about"', shell)
        self.assertIn('"/dashboard"', shell)
        self.assertIn('"/chat"', shell)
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
        self.assertNotIn('"${GITHUB_SHA}"', workflow)
        self.assertIn("cp web/index.html web/.htaccess", workflow)
        self.assertIn("cp web/assets/app-shell.js", workflow)
        self.assertIn("Unexpected test or bytecode files", workflow)

    def test_no_fake_metrics_or_demo_credentials(self):
        combined = "\n".join(p.read_text(encoding="utf-8") for p in WEB.rglob("*") if p.is_file() and (p.suffix in {".html", ".css", ".js"} or p.name == ".htaccess"))
        for forbidden in ("demo@example.com", "password123", "99.9% uptime", "1,248 active users"):
            self.assertNotIn(forbidden, combined)

    def test_static_hosting_security_and_fallback(self):
        rules = (WEB / ".htaccess").read_text(encoding="utf-8")
        self.assertIn("Options -Indexes", rules)
        self.assertIn("X-Content-Type-Options", rules)
        self.assertIn("RewriteRule ^ index.html [L]", rules)

if __name__ == "__main__":
    unittest.main()
