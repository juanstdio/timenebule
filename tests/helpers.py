import email
import os
import re
import sqlite3
import sys
import tempfile
from email import policy

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from timenebule import migrations  # noqa: E402
from timenebule.audit import AuditLogger  # noqa: E402
from timenebule.auth import passwords  # noqa: E402
from timenebule.auth.authentication import AuthService  # noqa: E402
from timenebule.config import Config  # noqa: E402

passwords.configure(n=2 ** 10)   # scrypt barato sólo para tests (el costo viaja dentro de cada hash)


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, secs):
        self.t += secs


class Store:
    """Mini capa de acceso (q/q1/ex) sobre una base temporal, independiente de los globals del servidor."""

    def __init__(self, path):
        self.path = path
        self.c = sqlite3.connect(path, isolation_level=None)
        self.c.row_factory = sqlite3.Row
        self.c.execute("PRAGMA foreign_keys=ON")
        self.settings = {}

    def q(self, sql, a=()):
        return [dict(r) for r in self.c.execute(sql, a).fetchall()]

    def q1(self, sql, a=()):
        r = self.c.execute(sql, a).fetchone()
        return dict(r) if r else None

    def ex(self, sql, a=()):
        return self.c.execute(sql, a).lastrowid

    def get_setting(self, k):
        return self.settings.get(k, "")

    def set_setting(self, k, v):
        self.settings[k] = str(v)


def make_cfg(root, **kw):
    scripts = os.path.join(root, "scripts")
    os.makedirs(scripts, exist_ok=True)
    cfg = Config(data_dir=root, scripts_dir=scripts, allowed_dirs=[scripts])
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg


def make_service(root, cfg=None, clock=None):
    st = Store(os.path.join(root, "t.db"))
    migrations.apply(st.c, st.path)
    cfg = cfg or make_cfg(root)
    clock = clock or Clock()
    audit = AuditLogger(st.ex, "test")
    svc = AuthService(st.q, st.q1, st.ex, audit, st.get_setting, st.set_setting, lambda: cfg, clock=clock)
    return svc, st, cfg, clock


def mail_password(path):
    """Extrae la contraseña temporal de un correo guardado por el sendmail falso."""
    with open(path, "rb") as f:
        m = email.message_from_binary_file(f, policy=policy.default)
    body = m.get_body(preferencelist=("plain",)).get_content()
    return re.search(r"Contraseña temporal: (\S+)", body).group(1)


def fake_sendmail(root, ok=True, out=None):
    p = os.path.join(root, "sendmail-ok" if ok else "sendmail-fail")
    out = out or os.path.join(root, "mail.out")
    with open(p, "w") as f:
        f.write('#!/bin/sh\ncat > "%s"\n' % out if ok else
                '#!/bin/sh\ncat > "%s"\necho "boom: $(cat "%s")" >&2\nexit 75\n' % (out, out))   # falla y 'ecoa' el correo
    os.chmod(p, 0o755)
    return p, out


def db_dump(conn):
    return "\n".join(conn.iterdump())


class TmpCase:
    def make_tmp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
