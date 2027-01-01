import json
import threading
from urllib.parse import urlparse
import unittest
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

WEB = Path(__file__).resolve().parents[1]
PORT = 8765

class QuietHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB), **kwargs)
    def do_GET(self):
        requested = urlparse(self.path).path
        target = WEB / requested.lstrip("/")
        if requested != "/" and not target.exists():
            self.path = "/index.html"
        super().do_GET()

    def log_message(self, *_args):
        pass

@unittest.skipUnless(sync_playwright is not None, "Playwright is installed only in the browser QA workflow")
class BrowserSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", PORT), QuietHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def new_page(self, width=1280, height=900):
        context = self.browser.new_context(viewport={"width": width, "height": height})
        page = context.new_page()
        calls = []
        def mock_api(route):
            url = route.request.url
            calls.append(url)
            if url.endswith("/v1/me"):
                body = {"user": {"id": "owner-1", "display_name": "IROKA Owner", "email": "owner@example.test", "role": "owner", "must_change_password": False}}
            elif url.endswith("/v1/admin/overview"):
                body = {"users": 2, "active_sessions": 1, "conversations": 3}
            elif url.endswith("/v1/admin/users"):
                body = {"items": [
                    {"id": "owner-1", "display_name": "IROKA Owner", "email": "owner@example.test", "role": "owner", "status": "active", "must_change_password": False},
                    {"id": "user-2", "display_name": "Sample User", "email": "sample@example.test", "role": "user", "status": "active", "must_change_password": True}
                ]}
            elif url.endswith("/v1/admin/audit"):
                body = {"items": [{"action": "user.created", "target_type": "user", "outcome": "success", "created_at": "2026-12-30T06:00:00Z"}]}
            else:
                route.fulfill(status=404, content_type="application/json", body=json.dumps({"error": "not_found"}))
                return
            route.fulfill(status=200, content_type="application/json", body=json.dumps(body))
        page.route("**/v1/**", mock_api)
        return context, page, calls

    def test_admin_console_account_menu_filter_and_backend_boundary(self):
        context, page, calls = self.new_page()
        self.addCleanup(context.close)
        page.goto("http://127.0.0.1:" + str(PORT) + "/admin")
        page.get_by_role("heading", name="Command centre").wait_for()
        self.assertTrue(page.get_by_role("navigation").is_visible())
        self.assertTrue(page.get_by_role("button", name="Overview").is_visible())
        self.assertEqual(page.locator('.app-sidebar a[href="/chat"]').count(), 1)
        self.assertEqual(page.locator('.app-sidebar a[href="/knowledge"]').count(), 1)
        self.assertEqual(page.locator(".app-sidebar").evaluate("(el) => getComputedStyle(el).display"), "none")
        self.assertEqual(page.locator(".app-sidebar").evaluate("(el) => getComputedStyle(el).display"), "none")
        page.get_by_role("button", name="Access & audit").click()
        page.get_by_role("heading", name="User directory").wait_for()
        self.assertTrue(page.get_by_text("Recent audit activity").is_visible())
        self.assertTrue(page.get_by_text("Provision an account").is_visible())
        search = page.get_by_role("searchbox", name="Search user directory")
        search.fill("Sample User")
        self.assertTrue(page.get_by_text("Sample User").is_visible())
        self.assertFalse(page.locator(".admin-user-list").get_by_text("IROKA Owner", exact=True).is_visible())
        toggle = page.get_by_role("button", name="IROKA Owner")
        toggle.click()
        self.assertEqual(toggle.get_attribute("aria-expanded"), "true")
        page.keyboard.press("Escape")
        self.assertEqual(toggle.get_attribute("aria-expanded"), "false")
        page.goto("http://127.0.0.1:" + str(PORT) + "/knowledge")
        page.get_by_role("heading", name="Knowledge").wait_for()
        self.assertTrue(page.get_by_text("BACKEND REQUIRED", exact=False).is_visible())
        self.assertTrue(page.get_by_text("NOT CONNECTED", exact=False).is_visible())
        self.assertFalse(any("/v1/knowledge" in url for url in calls))

    def test_mobile_command_centre_navigation_and_layout(self):
        context, page, _calls = self.new_page(390, 844)
        self.addCleanup(context.close)
        page.goto("http://127.0.0.1:" + str(PORT) + "/admin")
        page.get_by_role("heading", name="Command centre").wait_for()
        self.assertTrue(page.locator(".admin-mobile-nav").is_visible())
        page.get_by_role("button", name="Cognition").last.click()
        page.get_by_role("heading", name="Inspect how IROKA thinks").wait_for()
        statuses = page.locator('.admin-cognitive-grid .admin-state[data-state="not-instrumented"]')
        self.assertEqual(statuses.count(), 4)
        self.assertTrue(all(status.is_visible() for status in statuses.all()))
        self.assertLessEqual(page.locator("body").evaluate("(el) => el.scrollWidth"), 390)

    def test_mobile_shell_keeps_navigation_and_content_usable(self):
        context, page, _calls = self.new_page(390, 844)
        self.addCleanup(context.close)
        page.goto("http://127.0.0.1:" + str(PORT) + "/knowledge")
        page.get_by_role("heading", name="Knowledge").wait_for()
        self.assertTrue(page.locator(".app-sidebar").is_visible())
        self.assertTrue(page.locator(".module-readiness-state").is_visible())
        self.assertEqual(page.locator(".app-body").evaluate("(el) => getComputedStyle(el).display"), "block")

    def test_public_welcome_and_about_routes_render(self):
        context, page, _calls = self.new_page()
        self.addCleanup(context.close)
        page.goto("http://127.0.0.1:" + str(PORT) + "/")
        self.assertTrue(page.locator(".hero h1").is_visible())
        page.goto("http://127.0.0.1:" + str(PORT) + "/about")
        self.assertTrue(page.locator(".about-hero h1").is_visible())

if __name__ == "__main__":
    unittest.main()
