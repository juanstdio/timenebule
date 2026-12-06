import contextlib
import io
import os
import sqlite3
import unittest

from helpers import (Clock, TmpCase, Store, db_dump, fake_sendmail, make_cfg, make_service, mail_password)  # noqa: E402
from timenebule import migrations  # noqa: E402
from timenebule.audit import AuditLogger, redact  # noqa: E402
from timenebule.auth import authorization as authz, bootstrap, passwords  # noqa: E402
from timenebule.auth.authentication import (Actor, AuthError, ConflictError, NotFoundError, RateLimited,  # noqa: E402
                                            RateLimiter, ValidationError)
from timenebule.auth.ldap import LdapConfig, LdapProvider, map_groups_to_role  # noqa: E402

PW = "Zorro-azul-ventana-77"


class TestPasswords(unittest.TestCase):
    def test_hash_format_and_verify(self):
        h = passwords.hash_password(PW)
        self.assertTrue(h.startswith("scrypt$"))
        self.assertNotIn(PW, h)
        self.assertEqual(passwords.verify_password(PW, h), (True, False))
        self.assertEqual(passwords.verify_password(PW + "x", h), (False, False))
        self.assertNotEqual(h, passwords.hash_password(PW))          # sal aleatoria

    def test_garbage_hash_never_raises(self):
        for bad in ("", "x", "md5$a$b", "scrypt$a$b$c$d$e", None):
            self.assertEqual(passwords.verify_password(PW, bad or ""), (False, False))

    def test_rehash_when_params_change(self):
        h = passwords.hash_password(PW)
        passwords.configure(n=2 ** 11)
        try:
            self.assertEqual(passwords.verify_password(PW, h), (True, True))
        finally:
            passwords.configure(n=2 ** 10)

    def test_unicode_normalisation(self):
        self.assertTrue(passwords.verify_password("Contraseña-larga-123", passwords.hash_password("Contrasen\u0303a-larga-123"))[0])

    def test_policy(self):
        passwords.validate_policy(PW, "pepe")
        for pw, user in (("corta", ""), ("", ""), ("a" * 300, ""), ("xx-ana-xx-yyyyyyyy", "ana"),
                         ("aaaaaaaaaaaaaaaa", ""), ("password", ""), (None, "")):
            with self.assertRaises(ValueError, msg=str(pw)):
                passwords.validate_policy(pw, user)

    def test_dummy_verify_runs(self):
        passwords.verify_dummy("lo-que-sea")


class TestRBAC(unittest.TestCase):
    """Definición independiente del spec: cada rol tiene EXACTAMENTE estos permisos."""
    EXPECTED = {
        "reader": {"system.read", "jobs.read", "runs.read"},
        "operator": {"system.read", "jobs.read", "runs.read", "jobs.run"},
        "editor": {"system.read", "jobs.read", "runs.read", "jobs.run", "jobs.create", "jobs.update"},
        "administrator": {"system.read", "jobs.read", "runs.read", "jobs.run", "jobs.create", "jobs.update",
                          "jobs.delete", "runs.kill", "settings.read", "settings.update", "users.manage", "audit.read"},
    }

    def test_exact_permissions(self):
        for role, perms in self.EXPECTED.items():
            self.assertEqual(set(authz.role_permissions(role)), perms, role)

    def test_unknown_role_has_nothing(self):
        self.assertEqual(authz.role_permissions("root"), frozenset())
        self.assertFalse(authz.has_permission("hacker", "system.read"))

    def test_hierarchy_is_strictly_increasing(self):
        sets = [authz.role_permissions(r) for r in authz.ROLES]
        for a, b in zip(sets, sets[1:]):
            self.assertTrue(a < b)


class TestLdapContract(unittest.TestCase):
    def test_group_mapping_picks_highest_privilege(self):
        m = {"CN=ops,OU=G": "operator", "cn=admins,ou=g": "administrator", "cn=ro,ou=g": "reader"}
        self.assertEqual(map_groups_to_role(["CN=OPS,ou=g", "cn=ADMINS,OU=G"], m), "administrator")
        self.assertEqual(map_groups_to_role(["cn=ro,ou=g"], m), "reader")
        self.assertIsNone(map_groups_to_role(["cn=otros"], m))
        self.assertIsNone(map_groups_to_role([], m))
        self.assertIsNone(map_groups_to_role(["x"], {"x": "superuser"}))   # rol inválido ignorado

    def test_provider_not_implemented(self):
        with self.assertRaises(NotImplementedError):
            LdapProvider(LdapConfig()).authenticate("a", "b")


class TestAudit(TmpCase, unittest.TestCase):
    def test_redaction(self):
        r = redact({"password": "x", "new_password": "y", "api_token": "t", "ssh_private_key": "k", "password_hash": "h",
                    "must_change_password": True, "user": "ana", "nested": {"secret": "s", "ok": 1}, "l": [{"token": "z"}]})
        self.assertEqual(r["password"], "***")
        self.assertEqual(r["new_password"], "***")
        self.assertEqual(r["api_token"], "***")
        self.assertEqual(r["ssh_private_key"], "***")
        self.assertEqual(r["password_hash"], "***")
        self.assertIs(r["must_change_password"], True)
        self.assertEqual(r["nested"], {"secret": "***", "ok": 1})
        self.assertEqual(r["l"], [{"token": "***"}])

    def test_append_only(self):
        self.make_tmp()
        svc, st, *_ = make_service(self.root)
        rid = svc.audit.log("t.action", "ok", actor="a", after={"password": "secreta", "x": 1})
        row = st.q1("SELECT * FROM audit_log WHERE id=?", (rid,))
        self.assertNotIn("secreta", row["after"])
        for sql in ("UPDATE audit_log SET result='x'", "DELETE FROM audit_log"):
            with self.assertRaises(sqlite3.DatabaseError):
                st.ex(sql)
        self.assertEqual(st.q1("SELECT COUNT(*) n FROM audit_log")["n"], 1)

    def test_failure_does_not_raise(self):
        def boom(*a, **k):
            raise sqlite3.OperationalError("db caída")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertIsNone(AuditLogger(boom).log("x"))
        self.assertIn("no se pudo registrar", err.getvalue())


class TestMigrations(TmpCase, unittest.TestCase):
    def conn(self, name="m.db"):
        self.make_tmp()
        p = os.path.join(self.root, name)
        c = sqlite3.connect(p, isolation_level=None)
        return c, p

    def test_fresh_to_latest(self):
        c, p = self.conn()
        self.assertEqual(migrations.apply(c, p), migrations.LATEST)
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
        self.assertTrue({"jobs", "runs", "users", "sessions", "audit_log", "schema_version"} <= names)

    def test_idempotent(self):
        c, p = self.conn()
        migrations.apply(c, p)
        n = c.execute("SELECT COUNT(*) FROM schema_version").fetchone()[0]
        migrations.apply(c, p)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM schema_version").fetchone()[0], n)

    def test_upgrade_legacy_db_keeps_data_and_backs_up(self):
        c, p = self.conn()
        c.executescript(migrations.BASELINE_SQL)       # base "de la versión anterior": sin schema_version
        c.execute("INSERT INTO jobs(name,script,schedule_type,interval_seconds,created) VALUES('viejo','a.py','interval',60,1)")
        migrations.apply(c, p)
        self.assertEqual(c.execute("SELECT name FROM jobs").fetchone()[0], "viejo")
        baks = [f for f in os.listdir(self.root) if ".bak-v" in f]
        self.assertEqual(len(baks), 1)
        b = sqlite3.connect(os.path.join(self.root, baks[0]))
        self.assertEqual(b.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 1)
        self.assertEqual(oct(os.stat(os.path.join(self.root, baks[0])).st_mode & 0o777), "0o600")

    def test_rollback_drops_auth_keeps_jobs(self):
        c, p = self.conn()
        migrations.apply(c, p)
        c.execute("INSERT INTO jobs(name,script,schedule_type,interval_seconds,created) VALUES('j','a.py','interval',60,1)")
        self.assertEqual(migrations.rollback(c, p, 1), 1)
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
        self.assertNotIn("users", names)
        self.assertNotIn("audit_log", names)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 1)
        self.assertEqual(migrations.apply(c, p), migrations.LATEST)    # y vuelve a subir

    def test_rollback_limits(self):
        c, p = self.conn()
        migrations.apply(c, p)
        for bad in (0, -1, 99):
            with self.assertRaises(migrations.MigrationError):
                migrations.rollback(c, p, bad)

    def test_newer_db_refused(self):
        c, p = self.conn()
        migrations.apply(c, p)
        c.execute("INSERT INTO schema_version(version,name,applied) VALUES(999,'futuro',0)")
        with self.assertRaises(migrations.MigrationError):
            migrations.apply(c, p)

    def test_failed_migration_rolls_back(self):
        c, p = self.conn()
        migrations.apply(c, p, target=1)
        orig = migrations.MIGRATIONS
        migrations.MIGRATIONS = orig + [(3, "rota", "CREATE TABLE ok_t(x); CREATE TABLE users(x);", None)]
        try:
            with self.assertRaises(migrations.MigrationError):
                migrations.apply(c, p, target=3)
        finally:
            migrations.MIGRATIONS = orig
        self.assertEqual(migrations.current_version(c), 2)
        self.assertIsNone(c.execute("SELECT 1 FROM sqlite_master WHERE name='ok_t'").fetchone())   # todo o nada


class TestRateLimiter(unittest.TestCase):
    def test_user_lockout_escalates_and_expires(self):
        clk = Clock()
        rl = RateLimiter(clock=clk)
        for _ in range(4):
            rl.fail("1.1.1.1", "ana")
        self.assertEqual(rl.check("2.2.2.2", "ana"), 0)
        rl.fail("1.1.1.1", "ana")
        self.assertAlmostEqual(rl.check("2.2.2.2", "ana"), 30)         # bloquea el USUARIO desde cualquier IP
        clk.advance(31)
        self.assertEqual(rl.check("2.2.2.2", "ana"), 0)
        rl.fail("1.1.1.1", "ana")
        self.assertAlmostEqual(rl.check("2.2.2.2", "ana"), 60)         # escalada exponencial
        rl.success("ana")
        self.assertEqual(rl.check("2.2.2.2", "ana"), 0)

    def test_ip_lockout(self):
        clk = Clock()
        rl = RateLimiter(clock=clk)
        for i in range(20):
            rl.fail("9.9.9.9", "u%d" % i)
        self.assertGreater(rl.check("9.9.9.9", "otro"), 0)
        self.assertEqual(rl.check("8.8.8.8", "otro"), 0)

    def test_window_slides(self):
        clk = Clock()
        rl = RateLimiter(clock=clk)
        for _ in range(4):
            rl.fail("1.1.1.1", "ana")
        clk.advance(901)
        rl.fail("1.1.1.1", "ana")
        self.assertEqual(rl.check("1.1.1.1", "ana"), 0)


class TestAuthService(TmpCase, unittest.TestCase):
    def setUp(self):
        self.make_tmp()
        self.svc, self.st, self.cfg, self.clk = make_service(self.root)
        self.admin = self.svc.create_user(None, "root-admin", PW, "administrator", must_change=False)
        self.actor = Actor("root-admin", self.admin["id"], "10.0.0.1")

    def login(self, user="root-admin", pw=PW, ip="10.0.0.9"):
        return self.svc.login(user, pw, ip, "pytest")

    def test_create_validations(self):
        for u in ("ab", "UPPER space", "a/b", "x" * 40, "", None):
            with self.assertRaises(ValidationError, msg=str(u)):
                self.svc.create_user(self.actor, u, PW, "reader")
        with self.assertRaises(ValidationError):
            self.svc.create_user(self.actor, "nuevo", PW, "superuser")
        with self.assertRaises(ValidationError):
            self.svc.create_user(self.actor, "nuevo", "corta", "reader")
        with self.assertRaises(ConflictError):
            self.svc.create_user(self.actor, "ROOT-ADMIN", PW, "reader")   # case-insensitive

    def test_password_never_stored_plain(self):
        self.assertNotIn(PW, db_dump(self.st.c))
        self.assertTrue(self.st.q1("SELECT password_hash h FROM users")["h"].startswith("scrypt$"))

    def test_login_ok_updates_user_and_audits(self):
        res = self.login()
        self.assertEqual(res.principal.role, "administrator")
        row = self.st.q1("SELECT * FROM users WHERE id=?", (self.admin["id"],))
        self.assertEqual(row["last_login_ip"], "10.0.0.9")
        self.assertEqual(self.st.q1("SELECT result FROM audit_log WHERE action='auth.login' ORDER BY id DESC")["result"], "ok")
        self.assertNotIn(res.token, db_dump(self.st.c))              # sólo se guarda el hash del token

    def test_failures_are_indistinguishable(self):
        errs = []
        for u, p in (("root-admin", "mala-mala-mala"), ("no-existe", "mala-mala-mala")):
            with self.assertRaises(AuthError) as cm:
                self.login(u, p, ip="7.7.7.7")
            errs.append(str(cm.exception))
        self.assertEqual(errs[0], errs[1])
        self.assertEqual(self.st.q1("SELECT COUNT(*) n FROM audit_log WHERE action='auth.login' AND result='fail'")["n"], 2)

    def test_lockout_applies_to_unknown_users_too(self):
        for _ in range(5):
            with self.assertRaises(AuthError):
                self.login("fantasma", "x", ip="6.6.6.6")
        with self.assertRaises(RateLimited):
            self.login("fantasma", "x", ip="6.6.6.6")
        for _ in range(5):
            with self.assertRaises((AuthError, RateLimited)):
                self.login("root-admin", "x", ip="5.5.5.5")
        with self.assertRaises(RateLimited):
            self.login("root-admin", PW, ip="5.5.5.5")                  # ni con la clave correcta mientras dura el bloqueo
        self.clk.advance(40)
        self.login("root-admin", PW, ip="5.5.5.5")

    def test_disabled_user_cannot_login_and_sessions_die(self):
        u = self.svc.create_user(self.actor, "persona", PW, "editor", must_change=False)
        tok = self.login("persona").token
        self.assertIsNotNone(self.svc.authenticate_request(tok))
        self.svc.update_user(self.actor, u["id"], enabled=False)
        self.assertIsNone(self.svc.authenticate_request(tok))
        with self.assertRaises(AuthError):
            self.login("persona")

    def test_session_idle_and_absolute_expiry(self):
        tok = self.login().token
        self.clk.advance(29 * 60)
        self.assertIsNotNone(self.svc.authenticate_request(tok))        # actividad renueva el idle
        self.clk.advance(29 * 60)
        self.assertIsNotNone(self.svc.authenticate_request(tok))
        self.clk.advance(31 * 60)
        self.assertIsNone(self.svc.authenticate_request(tok))           # idle > 30 min
        tok = self.login().token
        for _ in range(13):                                             # mantenerla activa 13 h
            self.clk.advance(3600)
            self.svc.authenticate_request(tok)
        self.assertIsNone(self.svc.authenticate_request(tok))           # tope absoluto 12 h

    def test_logout_invalidates(self):
        res = self.login()
        self.svc.logout(res.principal, "1.2.3.4")
        self.assertIsNone(self.svc.authenticate_request(res.token))
        self.assertEqual(self.st.q1("SELECT COUNT(*) n FROM audit_log WHERE action='auth.logout'")["n"], 1)

    def test_garbage_tokens(self):
        for t in (None, "", "x" * 500, "no-existe", 123):
            self.assertIsNone(self.svc.authenticate_request(t))

    def test_change_password_flow(self):
        a, b = self.login(), self.login()
        with self.assertRaises(AuthError):
            self.svc.change_password(a.principal, "incorrecta-1234", "Otra-clave-larga-99", "1.1.1.1")
        with self.assertRaises(ValidationError):
            self.svc.change_password(a.principal, PW, PW, "1.1.1.1")
        with self.assertRaises(ValidationError):
            self.svc.change_password(a.principal, PW, "corta", "1.1.1.1")
        self.svc.change_password(a.principal, PW, "Otra-clave-larga-99", "1.1.1.1")
        self.assertIsNotNone(self.svc.authenticate_request(a.token))    # la sesión actual sigue
        self.assertIsNone(self.svc.authenticate_request(b.token))       # las demás se invalidan
        with self.assertRaises(AuthError):
            self.login(pw=PW)
        self.login(pw="Otra-clave-larga-99")
        self.assertNotIn("Otra-clave-larga-99", db_dump(self.st.c))

    def test_temp_credential_expires_and_is_invalidated(self):
        self.svc.create_user(self.actor, "temporal", PW, "reader", must_change=True, ttl=3600)
        self.clk.advance(7200)
        with self.assertRaises(AuthError) as cm:
            self.login("temporal")
        self.assertIn("venció", str(cm.exception))
        self.svc.create_user(self.actor, "temporal2", PW, "reader", must_change=True)
        res = self.login("temporal2")
        self.assertTrue(res.principal.must_change)
        self.svc.change_password(res.principal, PW, "Definitiva-clave-55", "1.1.1.1")
        with self.assertRaises(AuthError):
            self.login("temporal2", PW)                                 # la temporal quedó invalidada
        self.assertFalse(self.login("temporal2", "Definitiva-clave-55").principal.must_change)

    def test_last_admin_protection_and_self_protection(self):
        other = self.svc.create_user(self.actor, "otro-admin", PW, "administrator", must_change=False)
        with self.assertRaises(ConflictError):
            self.svc.update_user(self.actor, self.admin["id"], enabled=False)   # no a uno mismo
        with self.assertRaises(ConflictError):
            self.svc.delete_user(self.actor, self.admin["id"])
        self.svc.update_user(self.actor, other["id"], role="reader")           # hay otro admin: se puede
        with self.assertRaises(ConflictError):
            self.svc.update_user(Actor("x", 999), self.admin["id"], role="reader")   # sería el último
        with self.assertRaises(ConflictError):
            self.svc.delete_user(Actor("x", 999), self.admin["id"])
        with self.assertRaises(NotFoundError):
            self.svc.update_user(self.actor, 424242, role="reader")

    def test_admin_password_reset(self):
        u = self.svc.create_user(self.actor, "victima", PW, "reader", must_change=False)
        tok = self.login("victima").token
        with self.assertRaises(ValidationError):
            self.svc.set_password(self.actor, self.admin["id"], "Clave-nueva-larga-12")   # a sí mismo: usar 'mi contraseña'
        self.svc.set_password(self.actor, u["id"], "Clave-nueva-larga-12", must_change=True)
        self.assertIsNone(self.svc.authenticate_request(tok))
        self.assertTrue(self.login("victima", "Clave-nueva-larga-12").principal.must_change)

    def test_role_change_audited_with_before_after(self):
        u = self.svc.create_user(self.actor, "cambia", PW, "reader")
        self.svc.update_user(self.actor, u["id"], role="editor")
        row = self.st.q1("SELECT * FROM audit_log WHERE action='user.role_change'")
        self.assertIn('"reader"', row["before"])
        self.assertIn('"editor"', row["after"])
        self.assertEqual(row["actor"], "root-admin")
        self.assertEqual(row["ip"], "10.0.0.1")

    def test_activity_and_listing(self):
        self.login()
        acts = self.svc.activity(self.admin["id"])
        self.assertTrue(any(a["action"] == "auth.login" for a in acts))
        self.assertEqual([u["username"] for u in self.svc.list_users()], ["root-admin"])
        self.assertNotIn("password_hash", self.svc.list_users()[0])

    def test_delete_keeps_audit(self):
        u = self.svc.create_user(self.actor, "borrable", PW, "reader")
        self.svc.delete_user(self.actor, u["id"])
        self.assertIsNone(self.st.q1("SELECT 1 FROM users WHERE username='borrable'"))
        self.assertGreaterEqual(self.st.q1("SELECT COUNT(*) n FROM audit_log WHERE action='user.delete'")["n"], 1)

    def test_onboarding_requires_reader_and_runs_once(self):
        res = self.login()
        self.assertTrue(self.svc.onboarding_required(res.principal))
        user = self.svc.complete_onboarding(res.principal, "primera", "Otra-clave-larga-99", "1.1.1.1")
        self.assertEqual(user["role"], "reader")
        self.assertFalse(self.svc.onboarding_required(res.principal))
        with self.assertRaises(ConflictError):
            self.svc.complete_onboarding(res.principal, "segunda", "Otra-clave-larga-99")
        self.assertEqual(self.st.q1("SELECT COUNT(*) n FROM audit_log WHERE action='onboarding.complete'")["n"], 1)
        reader = self.login("primera", "Otra-clave-larga-99").principal
        self.assertFalse(self.svc.onboarding_required(reader))          # sólo aplica al administrador


class TestBootstrap(TmpCase, unittest.TestCase):
    def setUp(self):
        self.make_tmp()
        self.svc, self.st, self.cfg, self.clk = make_service(self.root)

    def run_ensure(self, ok=True):
        self.cfg.sendmail_path, self.mail_out = fake_sendmail(self.root, ok)
        self.mail_out = os.path.join(self.root, "mail.out")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            res = bootstrap.ensure_admin(self.svc, self.cfg, self.st.get_setting, self.st.set_setting)
        return res, out.getvalue() + err.getvalue()

    def test_creates_admin_mails_credential_and_never_leaks(self):
        res, console = self.run_ensure(ok=True)
        self.assertEqual(res["status"], "created_mailed")
        pw = mail_password(self.mail_out)
        self.assertGreaterEqual(len(pw), 20)
        self.assertNotIn(pw, console)                                   # ni stdout ni stderr
        self.assertNotIn(pw, str(res))
        self.assertNotIn(pw, db_dump(self.st.c))                        # ni la base (sólo el hash), ni la auditoría
        res2 = self.svc.login("admin", pw, "127.0.0.1")
        self.assertTrue(res2.principal.must_change)                     # obliga a cambiarla
        self.assertEqual(res2.principal.role, "administrator")
        self.assertEqual(self.st.q1("SELECT result FROM audit_log WHERE action='bootstrap.mail'")["result"], "ok")

    def test_idempotent_even_after_admin_deleted(self):
        self.run_ensure()
        first = mail_password(self.mail_out)
        os.remove(self.mail_out)
        res, _ = self.run_ensure()
        self.assertEqual(res["status"], "exists")
        self.assertFalse(os.path.exists(self.mail_out))                 # no mandó otro correo
        self.st.ex("DELETE FROM users")
        res, _ = self.run_ensure()
        self.assertEqual(res["status"], "exists")                       # no regenera credenciales
        self.assertEqual(self.st.q1("SELECT COUNT(*) n FROM users")["n"], 0)
        self.assertEqual(len(first) > 0, True)

    def test_existing_admin_means_no_bootstrap(self):
        self.svc.create_user(None, "alguien", "Zorro-azul-ventana-77", "administrator", must_change=False)
        res, _ = self.run_ensure()
        self.assertEqual(res["status"], "exists")
        self.assertIsNone(self.st.q1("SELECT 1 FROM users WHERE username='admin'"))

    def test_redact_helper(self):
        self.assertEqual(bootstrap._redact("abc SECRET def SECRET", "SECRET"), "abc *** def ***")
        self.assertEqual(bootstrap._redact("x" * 500, "")[:5], "xxxxx")
        self.assertLessEqual(len(bootstrap._redact("x" * 500, "y")), 200)

    def test_mail_failure_reports_without_leaking_password(self):
        res, console = self.run_ensure(ok=False)
        self.assertEqual(res["status"], "created_mail_failed")
        self.assertIn("75", res["detail"])
        pw = mail_password(self.mail_out)            # el MTA roto guardó el correo y 'ecoó' su contenido en stderr
        dump = db_dump(self.st.c)
        for where, text in (("detalle", res["detail"]), ("consola", console), ("base/auditoría", dump)):
            self.assertNotIn(pw, text, where)
        self.assertEqual(self.st.q1("SELECT result FROM audit_log WHERE action='bootstrap.mail'")["result"], "fail")

    def test_no_mailer_available(self):
        self.cfg.sendmail_path = os.path.join(self.root, "no-existe")
        ok, detail = bootstrap.send_root_mail(self.cfg, "s", "b")
        self.assertFalse(ok)

    def test_console_reset_and_recovery_after_mail_failure(self):
        self.run_ensure(ok=False)                                       # admin creado, correo roto
        res = bootstrap.reset_admin(self.svc, self.cfg)
        pw = res["password"]
        self.assertTrue(pw)
        r = self.svc.login("admin", pw, "127.0.0.1")
        self.assertTrue(r.principal.must_change)
        self.assertEqual(self.st.q1("SELECT result FROM audit_log WHERE action='bootstrap.console_reset' ORDER BY id DESC")["result"], "ok")
        self.assertTrue(self.st.q1("SELECT actor FROM audit_log WHERE action='bootstrap.console_reset'")["actor"].startswith("console:"))
        self.assertNotIn(pw, db_dump(self.st.c))
        # reset por correo: la clave no se devuelve si el MTA la aceptó
        self.cfg.sendmail_path, _ = fake_sendmail(self.root, True)
        res = bootstrap.reset_admin(self.svc, self.cfg, mail=True)
        self.assertTrue(res["mailed"])
        self.assertIsNone(res["password"])
        self.assertNotEqual(mail_password(os.path.join(self.root, "mail.out")), pw)

    def test_reset_reenables_disabled_admin_and_revokes_sessions(self):
        self.run_ensure()
        pw = mail_password(self.mail_out)
        tok = self.svc.login("admin", pw, "127.0.0.1").token
        self.st.ex("UPDATE users SET enabled=0, role='reader'")
        res = bootstrap.reset_admin(self.svc, self.cfg)
        self.assertIsNone(self.svc.authenticate_request(tok))
        row = self.st.q1("SELECT enabled, role FROM users WHERE username='admin'")
        self.assertEqual((row["enabled"], row["role"]), (1, "administrator"))
        self.svc.login("admin", res["password"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
