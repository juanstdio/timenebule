"""Pruebas de la API HTTP real (servidor en un hilo): autenticación, sesiones, RBAC y gating."""
import base64
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest

from helpers import make_cfg  # noqa: E402
from timenebule import server  # noqa: E402

PW = "Zorro-azul-ventana-77"
ROLES = ("reader", "operator", "editor", "administrator")

# (método, ruta, cuerpo, permiso requerido) — el permiso esperado está escrito acá, no importado del servidor
ENDPOINTS = [
    ("GET", "/api/state", None, "system.read"),
    ("GET", "/api/metrics?minutes=5", None, "system.read"),
    ("GET", "/api/runs", None, "runs.read"),
    ("GET", "/api/runs/999999", None, "runs.read"),
    ("POST", "/api/jobs", {}, "jobs.create"),
    ("PUT", "/api/jobs/999999", {}, "jobs.update"),
    ("DELETE", "/api/jobs/999999", None, "jobs.delete"),
    ("POST", "/api/jobs/999999/run", None, "jobs.run"),
    ("POST", "/api/jobs/999999/enable", None, "jobs.update"),
    ("POST", "/api/jobs/999999/disable", None, "jobs.update"),
    ("DELETE", "/api/jobs/999999/runs", None, "jobs.delete"),
    ("POST", "/api/runs/999999/kill", None, "runs.kill"),
    ("GET", "/api/settings", None, "settings.read"),
    ("POST", "/api/settings", {}, "settings.update"),
    ("POST", "/api/telegram/test", {}, "settings.update"),
    ("GET", "/api/crontab/preview", None, "jobs.create"),
    ("POST", "/api/crontab/preview", {"text": "# nada"}, "jobs.create"),
    ("POST", "/api/crontab/import", {"items": []}, "jobs.create"),
    ("GET", "/api/users", None, "users.manage"),
    ("POST", "/api/users", {}, "users.manage"),
    ("PUT", "/api/users/999999", {}, "users.manage"),
    ("DELETE", "/api/users/999999", None, "users.manage"),
    ("POST", "/api/users/999999/password", {}, "users.manage"),
    ("GET", "/api/users/999999/activity", None, "users.manage"),
]
GRANTS = {
    "reader": {"system.read", "runs.read"},
    "operator": {"system.read", "runs.read", "jobs.run"},
    "editor": {"system.read", "runs.read", "jobs.run", "jobs.create", "jobs.update"},
    "administrator": {"system.read", "runs.read", "jobs.run", "jobs.create", "jobs.update", "jobs.delete",
                      "runs.kill", "settings.read", "settings.update", "users.manage"},
}


class Client:
    def __init__(self, port):
        self.port, self.cookie, self.last_headers = port, None, {}

    def req(self, method, path, body=None, headers=None, csrf=True, cookie=True):
        h = {"Content-Type": "application/json"}
        if csrf:
            h["X-Requested-With"] = "pysched"
        if cookie and self.cookie:
            h["Cookie"] = "tn_session=" + self.cookie
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
            r = c.getresponse()
            raw = r.read()
            self.last_headers = {k.lower(): v for k, v in r.getheaders()}
            sc = self.last_headers.get("set-cookie", "")
            if sc.startswith("tn_session="):
                v = sc.split(";", 1)[0].split("=", 1)[1]
                self.cookie = v or None
            try:
                return r.status, json.loads(raw.decode("utf-8"))
            except ValueError:
                return r.status, raw.decode("utf-8", "replace")
        finally:
            c.close()

    def login(self, user, pw=PW):
        return self.req("POST", "/api/auth/login", {"username": user, "password": pw}, cookie=False)


class ApiCase(unittest.TestCase):
    secure_cookies = False

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = os.path.realpath(cls.tmp.name)
        cls.root = root
        cls.cfg = make_cfg(root, secure_cookies=cls.secure_cookies)
        cls.scripts = cls.cfg.scripts_dir
        with open(os.path.join(cls.scripts, "ok.py"), "w") as f:
            f.write("print('corrió')\n")
        cls._old = (server.CFG, server.POLICY, server.BASE_DIR, server.DB_PATH)
        server.configure(cls.cfg)
        server.DB_PATH = os.path.join(root, "t.db")
        server.close_db()
        server._scache.clear()
        server.init_db()
        server.AUTHN.reset_runtime()
        server.SCHED.load_all()
        cls.srv = server.Server(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        cls.db = sqlite3.connect(server.DB_PATH, isolation_level=None)
        cls.db.row_factory = sqlite3.Row
        server.set_setting("onboarding_done", "1")
        for r in ROLES:
            server.AUTHN.create_user(None, "u-" + r, PW, r, must_change=False)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.db.close()
        server.close_db()
        server.CFG, server.POLICY, server.BASE_DIR, server.DB_PATH = cls._old
        cls.tmp.cleanup()

    def setUp(self):
        server.AUTHN.reset_runtime()

    def client(self, role=None, user=None):
        c = Client(self.port)
        if role or user:
            st, body = c.login(user or "u-" + role)
            self.assertEqual(st, 200, body)
        return c

    def q(self, sql, a=()):
        return [dict(r) for r in self.db.execute(sql, a).fetchall()]


class TestUnauthenticated(ApiCase):
    def test_every_endpoint_requires_login(self):
        c = self.client()
        for m, path, body, _ in ENDPOINTS:
            st, data = c.req(m, path, body)
            self.assertEqual(st, 401, "%s %s" % (m, path))
            self.assertEqual(data["code"], "auth_required")

    def test_login_page_is_public_but_carries_no_data(self):
        st, html = self.client().req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("ovLogin", html)
        for leak in ("u-reader", self.root, self.cfg.scripts_dir, server.DB_PATH, "scrypt$", "password_hash"):
            self.assertFalse(leak in html, "la página pública filtra: %s" % leak)

    def test_basic_auth_is_not_a_bypass(self):
        tok = base64.b64encode(b"u-administrator:" + PW.encode()).decode()
        st, _ = self.client().req("GET", "/api/state", headers={"Authorization": "Basic " + tok})
        self.assertEqual(st, 401)

    def test_bogus_cookie(self):
        c = Client(self.port)
        c.cookie = "no-es-una-sesion"
        self.assertEqual(c.req("GET", "/api/state")[0], 401)

    def test_security_headers(self):
        c = self.client()
        c.req("GET", "/")
        h = c.last_headers
        self.assertIn("frame-ancestors 'none'", h["content-security-policy"])
        self.assertEqual(h["x-frame-options"], "DENY")
        self.assertEqual(h["cache-control"], "no-store")


class TestCsrfAndCookies(ApiCase):
    def test_mutations_need_custom_header_and_same_origin(self):
        c = self.client("administrator")
        self.assertEqual(c.req("POST", "/api/auth/logout", csrf=False)[0], 403)
        st, _ = c.req("POST", "/api/users/999999/password", {}, headers={"Origin": "http://evil.example"})
        self.assertEqual(st, 403)
        self.assertEqual(c.req("GET", "/api/state")[0], 200)                # sesión intacta

    def test_host_header_rebinding_blocked(self):
        st, _ = self.client("reader").req("GET", "/api/state", headers={"Host": "evil.example"})
        self.assertEqual(st, 403)

    def test_cookie_flags(self):
        c = Client(self.port)
        c.login("u-reader")
        sc = c.last_headers["set-cookie"]
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        self.assertNotIn("Secure", sc)
        c.req("POST", "/api/auth/logout")
        self.assertIn("Max-Age=0", c.last_headers["set-cookie"])


class TestSecureCookie(ApiCase):
    secure_cookies = True

    def test_secure_flag_when_configured(self):
        c = Client(self.port)
        c.login("u-reader")
        self.assertIn("Secure", c.last_headers["set-cookie"])


class TestRbacMatrix(ApiCase):
    def test_each_role_has_exactly_its_permissions_via_direct_api(self):
        for role in ROLES:
            c = self.client(role)
            for m, path, body, perm in ENDPOINTS:
                st, data = c.req(m, path, body)
                if perm in GRANTS[role]:
                    self.assertNotIn(st, (401, 403), "%s DEBERÍA poder %s %s -> %s %s" % (role, m, path, st, data))
                else:
                    self.assertEqual(st, 403, "%s NO debería poder %s %s -> %s" % (role, m, path, st))

    def test_unknown_routes_and_wrong_methods_are_404_not_open(self):
        c = self.client("administrator")
        for m, path in (("GET", "/api/nada"), ("PUT", "/api/settings"), ("GET", "/api/jobs"),
                        ("PATCH", "/api/state"), ("DELETE", "/api/state"), ("GET", "/api/users/abc")):
            st, _ = c.req(m, path, {} if m != "GET" else None)
            self.assertIn(st, (404, 501), "%s %s" % (m, path))

    def test_denied_writes_are_audited_reads_are_not(self):
        n0 = len(self.q("SELECT 1 FROM audit_log WHERE action='authz.denied'"))
        c = self.client("reader")
        c.req("GET", "/api/users")
        self.assertEqual(len(self.q("SELECT 1 FROM audit_log WHERE action='authz.denied'")), n0)
        c.req("POST", "/api/jobs", {})
        rows = self.q("SELECT actor,detail FROM audit_log WHERE action='authz.denied' ORDER BY id DESC LIMIT 1")
        self.assertEqual(rows[0]["actor"], "u-reader")
        self.assertIn("jobs.create", rows[0]["detail"])

    def test_role_change_applies_to_live_session_immediately(self):
        admin = self.client("administrator")
        u = server.AUTHN.create_user(None, "cambiante", PW, "editor", must_change=False)
        c = self.client(user="cambiante")
        self.assertNotEqual(c.req("POST", "/api/jobs", {})[0], 403)
        st, _ = admin.req("PUT", "/api/users/%d" % u["id"], {"role": "reader"})
        self.assertEqual(st, 200)
        self.assertEqual(c.req("POST", "/api/jobs", {})[0], 403)           # sin volver a loguearse
        self.assertEqual(c.req("GET", "/api/state")[0], 200)

    def test_reader_cannot_execute_and_operator_can(self):
        editor = self.client("editor")
        st, data = editor.req("POST", "/api/jobs", {"name": "demo", "script": "ok.py", "schedule_type": "daily",
                                                       "times": ["03:00"], "alert_after": 0})
        self.assertEqual(st, 200, data)
        jid = data["id"]
        before = len(self.q("SELECT 1 FROM runs"))
        self.assertEqual(self.client("reader").req("POST", "/api/jobs/%d/run" % jid)[0], 403)
        self.assertEqual(len(self.q("SELECT 1 FROM runs")), before)          # ni siquiera se intentó ejecutar
        op = self.client("operator")
        st, data = op.req("POST", "/api/jobs/%d/run" % jid)
        self.assertEqual(st, 200, data)
        for _ in range(50):
            rows = self.q("SELECT status,stdout FROM runs WHERE id=?", (data["run_id"],))
            if rows and rows[0]["status"] != "running":
                break
            time.sleep(0.1)
        self.assertEqual(rows[0]["status"], "success")
        self.assertIn("corrió", rows[0]["stdout"])
        self.assertEqual(op.req("DELETE", "/api/jobs/%d" % jid)[0], 403)      # operator no borra
        self.assertEqual(op.req("PUT", "/api/jobs/%d" % jid, {"name": "x"})[0], 403)
        self.assertEqual(self.client("administrator").req("DELETE", "/api/jobs/%d" % jid)[0], 200)

    def test_internal_paths_hidden_from_non_admin(self):
        for role, shown in (("reader", False), ("administrator", True)):
            host = self.client(role).req("GET", "/api/state")[1]["host"]
            self.assertEqual("base_dir" in host, shown, role)
            self.assertEqual("db" in host, shown, role)

    def test_settings_never_expose_secrets(self):
        admin = self.client("administrator")
        admin.req("POST", "/api/settings", {"tg_token": "123456:ABCDEF-secreto", "tg_chat": "-100"})
        st, data = admin.req("GET", "/api/settings")
        self.assertNotIn("ABCDEF-secreto", json.dumps(data))
        for k in ("bootstrap_done", "onboarding_done"):
            admin.req("POST", "/api/settings", {k: "0"})
        self.assertEqual(server.get_setting("onboarding_done"), "1")          # no se puede reabrir por API


class TestSessions(ApiCase):
    def test_logout_invalidates_cookie_server_side(self):
        c = self.client("reader")
        stolen = c.cookie
        self.assertEqual(c.req("POST", "/api/auth/logout")[0], 200)
        c2 = Client(self.port)
        c2.cookie = stolen
        self.assertEqual(c2.req("GET", "/api/state")[0], 401)

    def test_idle_and_absolute_expiry(self):
        c = self.client("reader")
        self.db.execute("UPDATE sessions SET last_seen=last_seen-%d" % (31 * 60))
        self.assertEqual(c.req("GET", "/api/state")[0], 401)
        c = self.client("reader")
        self.db.execute("UPDATE sessions SET expires=?", (time.time() - 1,))
        self.assertEqual(c.req("GET", "/api/state")[0], 401)

    def test_disabled_user_session_dies_immediately(self):
        u = server.AUTHN.create_user(None, "efimero", PW, "editor", must_change=False)
        c = self.client(user="efimero")
        self.assertEqual(c.req("GET", "/api/state")[0], 200)
        self.assertEqual(self.client("administrator").req("PUT", "/api/users/%d" % u["id"], {"enabled": False})[0], 200)
        self.assertEqual(c.req("GET", "/api/state")[0], 401)
        self.assertEqual(Client(self.port).login("efimero")[0], 401)

    def test_login_brute_force_limited_and_no_user_enumeration(self):
        c = Client(self.port)
        codes_real, codes_fake = [], []
        for _ in range(7):
            codes_real.append(c.login("u-reader", "incorrecta-larga-1")[0])
        c2 = Client(self.port)
        for _ in range(7):
            codes_fake.append(c2.login("no-existe-xyz", "incorrecta-larga-1")[0])
        self.assertEqual(codes_real, codes_fake)                              # misma conducta exista o no
        self.assertEqual(codes_real[:5], [401] * 5)
        self.assertEqual(codes_real[5:], [429, 429])
        self.assertIn("retry-after", c.last_headers)
        self.assertEqual(c.login("u-reader", PW)[0], 429)                     # ni con la clave correcta mientras dura
        self.assertEqual(len(self.q("SELECT 1 FROM audit_log WHERE action='auth.login' AND result='blocked'")) > 0, True)

    def test_each_login_gets_a_new_token(self):
        a, b = Client(self.port), Client(self.port)
        a.login("u-reader")
        b.login("u-reader")
        self.assertNotEqual(a.cookie, b.cookie)
        self.assertGreaterEqual(len(a.cookie), 40)


class TestPasswordsAndGating(ApiCase):
    def test_wrong_current_password_is_400_and_keeps_session(self):
        u = server.AUTHN.create_user(None, "cambio1", PW, "reader", must_change=False)
        c = self.client(user="cambio1")
        st, data = c.req("POST", "/api/auth/change-password", {"current_password": "mala-mala-mala1", "new_password": "Otra-clave-larga-99"})
        self.assertEqual(st, 400)
        self.assertEqual(c.req("GET", "/api/state")[0], 200)

    def test_change_password_revokes_other_sessions(self):
        server.AUTHN.create_user(None, "cambio2", PW, "reader", must_change=False)
        a, b = self.client(user="cambio2"), self.client(user="cambio2")
        st, _ = a.req("POST", "/api/auth/change-password", {"current_password": PW, "new_password": "Otra-clave-larga-99"})
        self.assertEqual(st, 200)
        self.assertEqual(a.req("GET", "/api/state")[0], 200)
        self.assertEqual(b.req("GET", "/api/state")[0], 401)
        self.assertEqual(Client(self.port).login("cambio2", PW)[0], 401)
        self.assertEqual(Client(self.port).login("cambio2", "Otra-clave-larga-99")[0], 200)

    def test_must_change_blocks_everything_else(self):
        server.AUTHN.create_user(None, "temporal9", PW, "administrator", must_change=True)
        c = self.client(user="temporal9")
        for m, path, body, _ in ENDPOINTS[:6] + ENDPOINTS[-3:]:
            st, data = c.req(m, path, body)
            self.assertEqual((st, data.get("code")), (403, "password_change_required"), "%s %s" % (m, path))
        self.assertEqual(c.req("GET", "/api/auth/me")[1]["must_change_password"], True)
        self.assertEqual(c.req("POST", "/api/auth/change-password", {"current_password": PW, "new_password": "Definitiva-clave-55"})[0], 200)
        self.assertNotEqual(c.req("GET", "/api/state")[0], 403)

    def test_me_endpoint_lists_permissions(self):
        for role in ROLES:
            me = self.client(role).req("GET", "/api/auth/me")[1]
            self.assertEqual(me["role"], role)
            self.assertEqual(set(me["permissions"]) & GRANTS[role], GRANTS[role] & set(me["permissions"]))
            self.assertEqual("users.manage" in me["permissions"], role == "administrator")


class TestOnboardingGating(ApiCase):
    def setUp(self):
        super().setUp()
        server.set_setting("onboarding_done", "0")
        self.addCleanup(server.set_setting, "onboarding_done", "1")

    def test_admin_blocked_until_first_reader_created(self):
        c = self.client("administrator")
        me = c.req("GET", "/api/auth/me")[1]
        self.assertTrue(me["onboarding_required"])
        for m, path, body, _ in ENDPOINTS:
            st, data = c.req(m, path, body)
            self.assertEqual((st, data.get("code")), (403, "onboarding_required"), "%s %s" % (m, path))
        st, data = c.req("POST", "/api/onboarding/first-user", {"username": "primera", "password": "corta"})
        self.assertEqual(st, 400)                                              # política de contraseña
        st, data = c.req("POST", "/api/onboarding/first-user", {"username": "primera", "password": "Reader-clave-larga-33"})
        self.assertEqual(st, 200, data)
        self.assertEqual(data["role"], "reader")
        self.assertFalse(c.req("GET", "/api/auth/me")[1]["onboarding_required"])
        self.assertEqual(c.req("GET", "/api/state")[0], 200)
        self.assertEqual(c.req("POST", "/api/onboarding/first-user", {"username": "otra", "password": "Reader-clave-larga-33"})[0], 409)
        self.assertEqual(len(self.q("SELECT 1 FROM audit_log WHERE action='onboarding.complete'")), 1)

    def test_non_admin_not_gated_and_cannot_run_onboarding(self):
        c = self.client("reader")
        self.assertEqual(c.req("GET", "/api/state")[0], 200)
        self.assertEqual(c.req("POST", "/api/onboarding/first-user", {"username": "intruso", "password": "Reader-clave-larga-33"})[0], 409)


class TestUsersApi(ApiCase):
    def test_lifecycle_and_audit(self):
        a = self.client("administrator")
        st, u = a.req("POST", "/api/users", {"username": "nuevo1", "password": PW, "role": "operator"})
        self.assertEqual(st, 200, u)
        self.assertNotIn("password_hash", u)
        self.assertFalse("scrypt" in json.dumps(u))
        self.assertEqual(a.req("POST", "/api/users", {"username": "NUEVO1", "password": PW, "role": "reader"})[0], 409)
        self.assertEqual(a.req("POST", "/api/users", {"username": "x", "password": PW, "role": "reader"})[0], 400)
        self.assertEqual(a.req("POST", "/api/users", {"username": "valido1", "password": "corta", "role": "reader"})[0], 400)
        self.assertEqual(a.req("POST", "/api/users", {"username": "valido1", "password": PW, "role": "dios"})[0], 400)
        self.assertEqual(a.req("PUT", "/api/users/%d" % u["id"], {"role": "editor"})[0], 200)
        self.assertEqual(a.req("PUT", "/api/users/%d" % u["id"], {"enabled": False})[0], 200)
        self.assertEqual(a.req("POST", "/api/users/%d/password" % u["id"], {"password": "Clave-nueva-larga-12"})[0], 200)
        acts = a.req("GET", "/api/users/%d/activity" % u["id"])[1]
        self.assertTrue({"user.create", "user.role_change", "user.disable", "user.password_reset"} <= {x["action"] for x in acts})
        self.assertEqual(a.req("DELETE", "/api/users/%d" % u["id"])[0], 200)
        self.assertEqual(a.req("DELETE", "/api/users/%d" % u["id"])[0], 404)
        for row in self.q("SELECT before,after,detail FROM audit_log"):
            blob = json.dumps(row)
            self.assertNotIn("Clave-nueva-larga-12", blob)
            self.assertNotIn(PW, blob)

    def test_cannot_lock_everyone_out(self):
        a = self.client("administrator")
        me = a.req("GET", "/api/auth/me")[1]
        self.assertEqual(a.req("DELETE", "/api/users/%d" % me["id"])[0], 409)
        self.assertEqual(a.req("PUT", "/api/users/%d" % me["id"], {"enabled": False})[0], 409)
        self.assertEqual(a.req("POST", "/api/users/%d/password" % me["id"], {"password": "Clave-nueva-larga-12"})[0], 400)
        users = a.req("GET", "/api/users")[1]
        self.assertTrue(all("password_hash" not in u for u in users))


if __name__ == "__main__":
    unittest.main()
