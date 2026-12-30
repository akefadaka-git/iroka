import http.cookiejar
import json
import os
import subprocess
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8876"
ORIGIN = BASE
OWNER_EMAIL = "owner@example.test"
OWNER_PASSWORD = "Initial-Owner-Password-2026!"
TEMP_PASSWORD = "Temporary-User-Password-2026!"
NEW_PASSWORD = "Changed-User-Password-2026!"

def run_php(*args, env=None):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(["php", *args], cwd=ROOT, env=merged, text=True, capture_output=True, check=True)

class MySqlApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = {
            "IROKA_ENV": "test",
            "PUBLIC_ORIGIN": ORIGIN,
            "DB_HOST": os.environ["DB_HOST"],
            "DB_PORT": os.environ.get("DB_PORT", "3306"),
            "DB_NAME": os.environ["DB_NAME"],
            "DB_USER": os.environ["DB_USER"],
            "DB_PASSWORD": os.environ["DB_PASSWORD"],
        }
        migrator = {**cls.env, "DB_USER": os.environ["MIGRATOR_DB_USER"], "DB_PASSWORD": os.environ["MIGRATOR_DB_PASSWORD"]}
        first = run_php("bin/migrate.php", env=migrator)
        second = run_php("bin/migrate.php", env=migrator)
        if "SKIP 0001_initial.php" not in first.stdout or "SKIP 0001_initial.php" not in second.stdout:
            raise AssertionError("Migration ledger/repeated-run idempotency contract failed")
        run_php("bin/bootstrap-owner.php", env={**migrator,
            "IROKA_BOOTSTRAP_ADMIN_EMAIL": OWNER_EMAIL,
            "IROKA_BOOTSTRAP_ADMIN_PASSWORD": OWNER_PASSWORD})
        cls.server = subprocess.Popen(
            ["php", "-S", "127.0.0.1:8876", "-t", "web", "tests/php-router.php"],
            cwd=ROOT, env={**os.environ, **cls.env},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tls_env = {**os.environ, **cls.env, "IROKA_ENV": "production", "PUBLIC_ORIGIN": "http://127.0.0.1:8877"}
        tls_env.pop("DB_SSL_CA", None)
        cls.tls_server = subprocess.Popen(
            ["php", "-S", "127.0.0.1:8877", "-t", "web", "tests/php-router.php"],
            cwd=ROOT, env=tls_env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                urllib.request.urlopen(BASE + "/health/live", timeout=1).read()
                urllib.request.urlopen("http://127.0.0.1:8877/health/live", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)
        else:
            cls.server.terminate()
            cls.tls_server.terminate()
            raise AssertionError("PHP API test server did not start")

    @classmethod
    def tearDownClass(cls):
        for server in (cls.server, cls.tls_server):
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()

    def setUp(self):
        self.jar = http.cookiejar.CookieJar()
        self.client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request_with(self, client, path, method="GET", payload=None, expected=200):
        headers = {"Origin": ORIGIN, "Accept": "application/json"}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode()
        req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
        try:
            response = client.open(req, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        raw = response.read()
        self.assertEqual(response.code, expected, raw.decode(errors="replace"))
        if response.headers.get_content_type() == "application/json":
            return json.loads(raw or b"{}"), response.headers
        self.fail("API response was not JSON")

    def request(self, path, method="GET", payload=None, expected=200):
        return self.request_with(self.client, path, method, payload, expected)

    def login(self, email, password):
        return self.request("/v1/auth/login", "POST", {"email": email, "password": password})

    def test_production_database_connection_fails_closed_without_tls_ca(self):
        req = urllib.request.Request("http://127.0.0.1:8877/health/ready")
        try:
            response = urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        self.assertEqual(response.code, 503)
        self.assertEqual(json.loads(response.read())["status"], "not_ready")

    def test_health_and_unauthenticated_contract(self):
        live, _ = self.request("/health/live")
        ready, _ = self.request("/health/ready")
        self.assertEqual(live["status"], "live")
        self.assertEqual(ready["status"], "ready")
        unauth, _ = self.request("/v1/me", expected=401)
        self.assertEqual(unauth["error"], "authentication_required")

    def test_owner_login_provision_forced_password_and_workspace(self):
        owner, headers = self.login(OWNER_EMAIL, OWNER_PASSWORD)
        self.assertEqual(owner["user"]["role"], "owner")
        self.assertTrue(any(c.name == "iroka_session" for c in self.jar))
        overview, _ = self.request("/v1/admin/overview")
        self.assertEqual(overview["users"], 1)
        created, _ = self.request("/v1/admin/users", "POST", {
            "email": "member@example.test", "display_name": "Test Member",
            "role": "user", "temporary_password": TEMP_PASSWORD}, expected=201)
        second, _ = self.request("/v1/admin/users", "POST", {
            "email": "member2@example.test", "display_name": "Second Member",
            "role": "user", "temporary_password": TEMP_PASSWORD}, expected=201)
        self.assertTrue(created["must_change_password"])
        self.assertTrue(second["must_change_password"])
        self.request("/v1/auth/logout", "POST", {})
        self.login("member@example.test", TEMP_PASSWORD)
        me, _ = self.request("/v1/me")
        self.assertTrue(me["user"]["must_change_password"])
        self.request("/v1/conversations", expected=428)
        changed, _ = self.request("/v1/auth/change-password", "POST", {
            "current_password": TEMP_PASSWORD, "new_password": NEW_PASSWORD})
        self.assertTrue(changed["ok"])
        me, _ = self.request("/v1/me")
        self.assertFalse(me["user"]["must_change_password"])
        conversation, _ = self.request("/v1/conversations", "POST", {"title": "My private thread"}, expected=201)
        message, _ = self.request("/v1/conversations/" + conversation["id"] + "/messages", "POST", {"content": "A test message"}, expected=201)
        self.assertEqual(message["assistant_status"], "provider_not_configured")
        messages, _ = self.request("/v1/conversations/" + conversation["id"] + "/messages")
        self.assertEqual(messages["items"][0]["content"], "A test message")
        self.assertRegex(messages["items"][0]["created_at"], r"\+03:00$")
        self.request("/v1/admin/overview", expected=403)

        other_jar = http.cookiejar.CookieJar()
        other_client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(other_jar))
        self.request_with(other_client, "/v1/auth/login", "POST", {"email": "member2@example.test", "password": TEMP_PASSWORD})
        self.request_with(other_client, "/v1/auth/change-password", "POST", {
            "current_password": TEMP_PASSWORD, "new_password": "Second-Member-Password-2026!"})
        self.request_with(other_client, "/v1/conversations/" + conversation["id"] + "/messages", expected=404)

        owner_jar = http.cookiejar.CookieJar()
        owner_client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(owner_jar))
        self.request_with(owner_client, "/v1/auth/login", "POST", {"email": OWNER_EMAIL, "password": OWNER_PASSWORD})
        self.request_with(owner_client, "/v1/admin/users/" + created["id"] + "/role", "PATCH", {"role": "auditor"})
        self.request("/v1/me", expected=401)
        self.request_with(owner_client, "/v1/admin/users/" + created["id"] + "/status", "PATCH", {"status": "suspended"})
        self.request_with(owner_client, "/v1/admin/users/" + created["id"] + "/sessions/revoke", "POST", {})
        directory, _ = self.request_with(owner_client, "/v1/admin/users")
        member = next(item for item in directory["items"] if item["id"] == created["id"])
        self.assertEqual(member["role"], "auditor")
        self.assertEqual(member["status"], "suspended")
        audit, _ = self.request_with(owner_client, "/v1/admin/audit")
        self.assertTrue(any(item["action"] == "admin.user.role.change" for item in audit["items"]))

    def test_single_owner_constraint_is_enforced_by_mysql(self):
        run_php("tests/mysql-constraints.php", env=self.env)
        run_php("tests/mysql-unique-owner.php", env={**self.env, "DB_USER": os.environ["MIGRATOR_DB_USER"], "DB_PASSWORD": os.environ["MIGRATOR_DB_PASSWORD"]})
        run_php("tests/runtime-grants.php", env=self.env)

if __name__ == "__main__":
    unittest.main()
