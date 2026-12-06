import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from timenebule import __version__, security, server  # noqa: E402
from timenebule.config import Config, ConfigError, load_config  # noqa: E402

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def make_cfg(root, **kw):
    base = dict(data_dir=root, scripts_dir=os.path.join(root, "scripts"),
                allowed_dirs=[os.path.join(root, "scripts")])
    base.update(kw)
    return Config(**base)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        self.scripts = os.path.join(self.root, "scripts")
        self.outside = os.path.join(self.root, "outside")
        os.makedirs(self.scripts)
        os.makedirs(self.outside)
        self.ok = self.write(self.scripts, "ok.py")
        self.evil = self.write(self.outside, "evil.py")

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def write(d, name, mode=0o644):
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write("print('x')\n")
        os.chmod(p, mode)
        return p

    def policy(self, **kw):
        return security.PathPolicy(make_cfg(self.root, **kw))


class TestPaths(Base):
    def test_relative_resolves_inside(self):
        self.assertEqual(self.policy().check_script("ok.py"), self.ok)

    def test_absolute_inside_ok(self):
        self.assertEqual(self.policy().check_script(self.ok), self.ok)

    def test_outside_rejected(self):
        with self.assertRaises(security.PolicyError):
            self.policy().check_script(self.evil)

    def test_system_file_rejected(self):
        with self.assertRaises(security.PolicyError):
            self.policy().check_script("/etc/passwd")

    def test_traversal_rejected(self):
        for p in ("../outside/evil.py", "sub/../../outside/evil.py", self.scripts + "/../outside/evil.py"):
            with self.assertRaises(security.PolicyError, msg=p):
                self.policy().check_script(p)

    def test_null_byte_and_empty(self):
        for p in ("ok.py\x00.txt", "", "   ", None):
            with self.assertRaises(security.PolicyError):
                self.policy().check_script(p)

    def test_symlink_escape_rejected_in_both_modes(self):
        link = os.path.join(self.scripts, "link.py")
        os.symlink(self.evil, link)
        for mode in ("within", "deny"):
            with self.assertRaises(security.PolicyError, msg=mode):
                self.policy(symlinks=mode).check_script("link.py")

    def test_symlink_inside_within_vs_deny(self):
        link = os.path.join(self.scripts, "alias.py")
        os.symlink(self.ok, link)
        self.assertEqual(self.policy(symlinks="within").check_script("alias.py"), self.ok)
        with self.assertRaises(security.PolicyError):
            self.policy(symlinks="deny").check_script("alias.py")

    def test_symlinked_directory_deny(self):
        os.symlink(self.scripts, os.path.join(self.scripts, "loop"))
        with self.assertRaises(security.PolicyError):
            self.policy(symlinks="deny").check_script("loop/ok.py")

    def test_reach_root_via_outside_symlink_deny(self):
        alias = os.path.join(self.outside, "alias_scripts")
        os.symlink(self.scripts, alias)
        with self.assertRaises(security.PolicyError):
            self.policy(symlinks="deny").check_script(os.path.join(alias, "ok.py"))

    def test_missing_and_not_regular(self):
        with self.assertRaises(security.PolicyError):
            self.policy().check_script("nope.py")
        os.makedirs(os.path.join(self.scripts, "dir.py"))
        with self.assertRaises(security.PolicyError):
            self.policy().check_script("dir.py")
        self.assertEqual(self.policy().check_script("nope.py", must_exist=False),
                         os.path.join(self.scripts, "nope.py"))

    def test_world_writable_rejected(self):
        p = self.write(self.scripts, "ww.py", 0o666)
        os.chmod(p, 0o666)
        with self.assertRaises(security.PolicyError):
            self.policy().check_script("ww.py")
        self.assertEqual(self.policy(reject_world_writable=False).check_script("ww.py"), p)

    def test_world_writable_parent_rejected(self):
        os.chmod(self.scripts, 0o777)
        with self.assertRaises(security.PolicyError):
            self.policy().check_script("ok.py")
        os.chmod(self.scripts, 0o1777)   # sticky: aceptado
        self.policy().check_script("ok.py")

    @unittest.skipIf(IS_ROOT, "root ignora permisos de archivo")
    def test_unreadable_rejected(self):
        p = self.write(self.scripts, "noread.py", 0o200)
        with self.assertRaises(security.PolicyError):
            self.policy().check_script("noread.py")
        os.chmod(p, 0o600)

    def test_cwd(self):
        sub = os.path.join(self.scripts, "sub")
        os.makedirs(sub)
        self.assertEqual(self.policy().check_cwd("sub"), sub)
        with self.assertRaises(security.PolicyError):
            self.policy().check_cwd(self.outside)
        with self.assertRaises(security.PolicyError):
            self.policy().check_cwd("ok.py")

    def test_multiple_roots(self):
        pol = security.PathPolicy(make_cfg(self.root, allowed_dirs=[self.scripts, self.outside]))
        self.assertEqual(pol.check_script(self.evil), self.evil)


class TestInterpreterAndCommands(Base):
    def test_interpreter_default_and_allowlist(self):
        pol = self.policy()
        self.assertEqual(pol.check_interpreter(""), os.path.realpath(sys.executable))
        with self.assertRaises(security.PolicyError):
            pol.check_interpreter("/bin/sh")
        with self.assertRaises(security.PolicyError):
            pol.check_interpreter("/no/existe/python")

    def test_commands_no_shell_by_default(self):
        pol = self.policy()
        for c in ("echo a | grep a", "ls > /tmp/x", "a; b", "a && b", "echo `id`", "echo $(id)", "a &"):
            with self.assertRaises(security.PolicyError, msg=c):
                pol.plan_command(c)

    def test_command_must_be_authorised(self):
        with self.assertRaises(security.PolicyError):
            self.policy().plan_command("ls -l")
        with self.assertRaises(security.PolicyError):
            self.policy().plan_command("/bin/ls -l")
        pol = self.policy(allowed_commands=["/bin/ls"])
        argv, use_shell = pol.plan_command("ls -l /tmp")
        self.assertFalse(use_shell)
        self.assertEqual(argv[0], os.path.realpath("/bin/ls"))
        self.assertEqual(argv[1:], ["-l", "/tmp"])

    def test_command_inside_allowed_dir(self):
        exe = self.write(self.scripts, "tool.sh", 0o755)
        argv, use_shell = self.policy().plan_command(exe + " --x")
        self.assertEqual(argv, [exe, "--x"])
        with self.assertRaises(security.PolicyError):
            self.policy().plan_command(self.write(self.outside, "t.sh", 0o755))

    def test_legacy_shell_is_opt_in(self):
        cmd, use_shell = self.policy(allow_shell_jobs=True).plan_command("echo a | cat")
        self.assertTrue(use_shell)


class TestEnvAndSecrets(Base):
    def test_env_filtering(self):
        fake = {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C", "TIMENEBULE_AUTH": "a:b", "PYSCHED_AUTH": "a:b",
                "AWS_SECRET_ACCESS_KEY": "x", "PYTHONPATH": "/evil", "HOME": "/h"}
        with mock.patch.dict(os.environ, fake, clear=True):
            env = security.safe_env(make_cfg(self.root), {"X": "1"})
        self.assertEqual(env, {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C", "HOME": "/h", "X": "1"})

    def test_env_default_path(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn("PATH", security.safe_env(make_cfg(self.root)))

    def test_secret_file_perms(self):
        p = os.path.join(self.root, "tok")
        with open(p, "w") as f:
            f.write(" 123:ABC \n")
        os.chmod(p, 0o640)
        self.assertEqual(security.read_secret_file(p), "123:ABC")
        os.chmod(p, 0o644)
        with self.assertRaises(security.PolicyError):
            security.read_secret_file(p)

    def test_harden_db_files(self):
        p = os.path.join(self.root, "x.db")
        for suf in ("", "-wal", "-shm"):
            open(p + suf, "w").close()
            os.chmod(p + suf, 0o666)
        security.harden_db_files(p)
        for suf in ("", "-wal", "-shm"):
            self.assertEqual(stat.S_IMODE(os.stat(p + suf).st_mode), 0o600)


class TestRoot(unittest.TestCase):
    def test_refuses_root(self):
        with mock.patch("os.geteuid", return_value=0):
            with self.assertRaises(SystemExit):
                security.assert_not_root()

    def test_allows_non_root(self):
        with mock.patch("os.geteuid", return_value=1000):
            security.assert_not_root()


class TestConfig(Base):
    def conf(self, text):
        p = os.path.join(self.root, "t.conf")
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_load_and_defaults(self):
        c = load_config(self.conf("[paths]\ndata_dir=%s\nscripts_dir=%s\nallowed_dirs=%s\n"
                                  % (self.root, self.scripts, self.scripts)))
        self.assertEqual(c.allowed_dirs, [self.scripts])
        self.assertFalse(c.allow_shell_jobs)
        self.assertEqual(c.symlinks, "within")

    def test_scripts_dir_always_allowed(self):
        c = load_config(self.conf("[paths]\ndata_dir=%s\nscripts_dir=%s\nallowed_dirs=%s\n"
                                  % (self.root, self.scripts, self.outside)))
        self.assertEqual(set(c.allowed_dirs), {self.scripts, self.outside})

    def test_dangerous_roots_rejected(self):
        for d in ("/", "/etc", "/usr", "/home"):
            with self.assertRaises(ConfigError, msg=d):
                load_config(self.conf("[paths]\nallowed_dirs=%s\n" % d))

    def test_bad_symlink_mode_and_missing_file(self):
        with self.assertRaises(ConfigError):
            load_config(self.conf("[security]\nsymlinks=maybe\n"))
        with self.assertRaises(ConfigError):
            load_config(os.path.join(self.root, "no.conf"))

    def test_single_version_source(self):
        self.assertEqual(server.VERSION, __version__)


class TestServerIntegration(Base):
    """validate_job / build_command usan la política (alta Y ejecución)."""

    def setUp(self):
        super().setUp()
        self._old = (server.CFG, server.POLICY, server.BASE_DIR, server.DB_PATH)
        server.configure(make_cfg(self.root))

    def tearDown(self):
        server.CFG, server.POLICY, server.BASE_DIR, server.DB_PATH = self._old
        super().tearDown()

    def job(self, **kw):
        d = {"name": "j", "script": "ok.py", "schedule_type": "interval", "interval_seconds": 60}
        d.update(kw)
        return d

    def test_valid_job(self):
        self.assertEqual(server.validate_job(self.job())["script"], "ok.py")

    def test_rejects_outside_traversal_and_cwd(self):
        for kw in ({"script": self.evil}, {"script": "../outside/evil.py"}, {"cwd": self.outside},
                   {"interpreter": "/bin/sh"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                server.validate_job(self.job(**kw))

    def test_shell_job_rejected_by_default(self):
        with self.assertRaises(ValueError):
            server.validate_job(self.job(kind="shell", script="echo hi | cat"))

    def test_build_command_revalidates_at_exec_time(self):
        j = dict(server.validate_job(self.job()), id=1)
        argv, shell, cwd, _ = server.build_command(j)
        self.assertEqual(argv[2], self.ok)               # ruta canónica
        self.assertEqual(cwd, self.scripts)
        self.assertFalse(shell)
        os.remove(self.ok)                               # el archivo cambia después del alta
        os.symlink(self.evil, self.ok)
        with self.assertRaises(security.PolicyError):
            server.build_command(j)

    def test_db_job_saved_before_policy_change_is_blocked(self):
        j = dict(server.validate_job(self.job()), id=1)
        server.configure(make_cfg(self.root, allowed_dirs=[self.outside]))
        with self.assertRaises(security.PolicyError):
            server.build_command(j)

    def test_crontab_import_applies_policy(self):
        text = ("*/5 * * * * python3 %s\n"
                "*/5 * * * * python3 %s\n"
                "0 1 * * * /usr/bin/foo | grep x\n" % (self.ok, self.evil))
        items = server.parse_crontab(text)
        self.assertTrue(items[0]["ok"])
        self.assertFalse(items[1]["ok"])
        self.assertIn("Política de seguridad", items[1]["error"])
        self.assertFalse(items[2]["ok"])


if __name__ == "__main__":
    unittest.main()
