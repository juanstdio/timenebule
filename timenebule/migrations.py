# -*- coding: utf-8 -*-
"""Migraciones de esquema SQLite con versionado (tabla schema_version).

* Cada migración corre en una transacción (todo o nada).
* Antes de migrar una base con datos se hace un backup consistente (API de backup de sqlite3).
* Migraciones reversibles cuando es posible (`down`); la baseline NO lo es (borraría los datos).
* Una base con versión más nueva que este programa se rechaza (no se degrada en silencio).
"""
import glob
import os
import sqlite3
import time


class MigrationError(Exception):
    pass


BASELINE_SQL = """
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'python',
  script TEXT NOT NULL,
  args TEXT NOT NULL DEFAULT '',
  interpreter TEXT NOT NULL DEFAULT '',
  cwd TEXT NOT NULL DEFAULT '',
  schedule_type TEXT NOT NULL,
  interval_seconds INTEGER,
  times TEXT,
  weekdays TEXT,
  cron_expr TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  notify TEXT NOT NULL DEFAULT 'none',
  alert_after INTEGER NOT NULL DEFAULT 60,
  kill_after INTEGER NOT NULL DEFAULT 0,
  allow_overlap INTEGER NOT NULL DEFAULT 0,
  last_run REAL,
  last_status TEXT,
  created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  job_name TEXT,
  trigger TEXT,
  started REAL,
  finished REAL,
  duration REAL,
  status TEXT,
  exit_code INTEGER,
  pid INTEGER,
  cmd TEXT,
  stdout TEXT,
  stderr TEXT,
  truncated INTEGER NOT NULL DEFAULT 0,
  alerted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_runs_job ON runs(job_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_runs_started ON runs(started);
CREATE TABLE IF NOT EXISTS metrics(
  ts REAL PRIMARY KEY,
  cpu REAL, load1 REAL, load5 REAL, load15 REAL,
  mem_pct REAL, mem_avail_mb REAL, swap_pct REAL,
  disk_pct REAL, disk_free_gb REAL,
  rx_kbps REAL, tx_kbps REAL,
  running INTEGER, proc_rss_mb REAL
);
CREATE TABLE IF NOT EXISTS outbox(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created REAL NOT NULL,
  text TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT
);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
"""

AUTH_UP = """
CREATE TABLE users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT,
  role TEXT NOT NULL CHECK(role IN ('administrator','editor','operator','reader')),
  enabled INTEGER NOT NULL DEFAULT 1,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  password_expires REAL,
  auth_source TEXT NOT NULL DEFAULT 'local',
  created REAL NOT NULL,
  created_by TEXT,
  password_changed REAL,
  last_login REAL,
  last_login_ip TEXT
);
CREATE TABLE sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created REAL NOT NULL,
  last_seen REAL NOT NULL,
  expires REAL NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX ix_sessions_user ON sessions(user_id);
CREATE TABLE audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  instance TEXT,
  actor TEXT,
  actor_id INTEGER,
  ip TEXT,
  action TEXT NOT NULL,
  entity TEXT,
  entity_id TEXT,
  before TEXT,
  after TEXT,
  result TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX ix_audit_ts ON audit_log(ts);
CREATE INDEX ix_audit_actor ON audit_log(actor_id, id);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log es append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log es append-only'); END;
"""

AUTH_DOWN = """
DROP TRIGGER IF EXISTS audit_no_update;
DROP TRIGGER IF EXISTS audit_no_delete;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS users;
DELETE FROM settings WHERE k IN ('bootstrap_done', 'onboarding_done');
"""

# (versión, nombre, up, down)  -- down=None: irreversible
MIGRATIONS = [
    (1, "baseline", BASELINE_SQL, None),
    (2, "auth_and_audit", AUTH_UP, AUTH_DOWN),
]
LATEST = MIGRATIONS[-1][0]


def current_version(conn):
    try:
        return conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] or 0
    except sqlite3.OperationalError:
        return 0


def _has_data(conn):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE name='jobs'").fetchone() is not None


def _backup(conn, db_path, version):
    if not db_path or db_path == ":memory:" or not _has_data(conn):
        return None
    dst = "%s.bak-v%d-%s" % (db_path, version, time.strftime("%Y%m%d%H%M%S"))
    out = sqlite3.connect(dst)
    try:
        conn.backup(out)
    finally:
        out.close()
    try:
        os.chmod(dst, 0o600)
    except OSError:
        pass
    for old in sorted(glob.glob(db_path + ".bak-v*"))[:-5]:   # conserva los 5 más recientes
        try:
            os.remove(old)
        except OSError:
            pass
    return dst


def _run(conn, script, version, name, up):
    stamp = ("INSERT INTO schema_version(version,name,applied) VALUES(%d,'%s',%f);" % (version, name, time.time())
             if up else "DELETE FROM schema_version WHERE version=%d;" % version)
    try:
        conn.executescript("BEGIN IMMEDIATE;\n%s\n%s\nCOMMIT;" % (script, stamp))
    except Exception as e:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise MigrationError("falló la migración %d (%s): %s" % (version, name, e))


def _ensure_table(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS schema_version("
                 "version INTEGER PRIMARY KEY, name TEXT, applied REAL)")


def apply(conn, db_path, target=None):
    """Aplica las migraciones pendientes hasta `target` (por defecto la última)."""
    _ensure_table(conn)
    cur, target = current_version(conn), target or LATEST
    if cur > LATEST:
        raise MigrationError("la base tiene esquema v%d, más nuevo que este programa (v%d): actualizá TimeNebule"
                             % (cur, LATEST))
    pending = [m for m in MIGRATIONS if cur < m[0] <= target]
    if pending:
        _backup(conn, db_path, cur)
    for version, name, up, _down in pending:
        _run(conn, up, version, name, True)
    return current_version(conn)


def rollback(conn, db_path, target):
    """Revierte hasta `target` usando los `down`. Pérdida de datos de las tablas eliminadas."""
    _ensure_table(conn)
    cur = current_version(conn)
    if target < 1 or target > cur:
        raise MigrationError("versión destino inválida (actual: v%d, mínima reversible: v1)" % cur)
    todo = [m for m in reversed(MIGRATIONS) if target < m[0] <= cur]
    if any(m[3] is None for m in todo):
        raise MigrationError("hay migraciones irreversibles en ese rango")
    _backup(conn, db_path, cur)
    for version, name, _up, down in todo:
        _run(conn, down, version, name, False)
    return current_version(conn)
