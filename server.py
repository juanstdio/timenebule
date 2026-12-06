#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TimeNebule - scheduler de scripts Python estilo AutoSys, en un solo archivo.

* Sin dependencias externas (solo biblioteca estándar; usa psutil si está instalado).
* Interfaz web sin CDN (funciona sin internet): http://127.0.0.1:8787
* Base SQLite (modo WAL) junto al script: pysched.db  (jobs, ejecuciones, logs, métricas, cola Telegram)
* Programación: cada N segundos/minutos/horas, "a las HH:MM" (una o varias veces al día,
  con días de semana) o expresión cron de 5 campos.
* Telegram: logs de ejecuciones + alerta si un job supera el umbral (60 s por defecto).
  Los mensajes pasan por una cola persistente con reintentos: si se cae internet no se pierden.
* Telemetría del host (CPU usada/disponible, RAM, swap, disco, load, red) guardada en SQLite.
* Importador de crontab (crontab -l o texto pegado).

Uso:
    python3 pysched.py                        # 127.0.0.1:8787
    python3 pysched.py --port 9000 --auth admin:secreto --host 0.0.0.0
"""
import argparse
import base64
import functools
import hmac
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, time as dtime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import psutil  # opcional
except Exception:  # pragma: no cover
    psutil = None

VERSION = "1.0"
HOSTNAME = socket.gethostname()
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "pysched.db")
AUTH = ""            # "usuario:clave" (opcional)
BIND_HOST = "127.0.0.1"
STOP = threading.Event()
START_TS = time.time()

# ----------------------------------------------------------------------------
# Base de datos
# ----------------------------------------------------------------------------
_local = threading.local()
WLOCK = threading.RLock()

SCHEMA = """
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

DEFAULTS = {
    "tg_token": "", "tg_chat": "", "tg_enabled": "0", "tg_alert_long": "1",
    "retention_days": "30", "metrics_retention_days": "7", "metrics_interval": "5",
    "max_concurrent": "16", "max_output_kb": "256", "tg_last_error": "",
}


def db():
    c = getattr(_local, "c", None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA busy_timeout=30000")
        c.execute("PRAGMA foreign_keys=ON")
        _local.c = c
    return c


def close_db():
    c = getattr(_local, "c", None)
    if c is not None:
        try:
            c.close()
        except Exception:
            pass
        _local.c = None


def q(sql, args=()):
    return [dict(r) for r in db().execute(sql, args).fetchall()]


def q1(sql, args=()):
    r = db().execute(sql, args).fetchone()
    return dict(r) if r else None


def ex(sql, args=()):
    with WLOCK:
        return db().execute(sql, args).lastrowid


def init_db():
    with WLOCK:
        db().executescript(SCHEMA)
        # ejecuciones que quedaron "running" por un corte/reinicio
        ex("UPDATE runs SET status='orphaned', finished=? WHERE status='running'", (time.time(),))


_scache = {}
_slock = threading.Lock()


def get_setting(k):
    with _slock:
        if k in _scache:
            return _scache[k]
    row = q1("SELECT v FROM settings WHERE k=?", (k,))
    val = row["v"] if row and row["v"] is not None else DEFAULTS.get(k, "")
    with _slock:
        _scache[k] = val
    return val


def set_setting(k, v):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
    with _slock:
        _scache[k] = str(v)


def get_int(k):
    try:
        return int(get_setting(k))
    except (TypeError, ValueError):
        return int(DEFAULTS[k])


# ----------------------------------------------------------------------------
# Programación (interval / daily / cron)
# ----------------------------------------------------------------------------
DAYN = ["Lun", "Mar", "Mié", "Jue", "Vie", "Sáb", "Dom"]
MACROS = {
    "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *",
}
MON_NAMES = {n: i + 1 for i, n in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}
DOW_NAMES = {n: i for i, n in enumerate("sun mon tue wed thu fri sat".split())}
TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?$")


def _parse_field(field, lo, hi, names=None):
    def conv(x):
        x = x.strip().lower()
        if names and x in names:
            return names[x]
        if not x.isdigit():
            raise ValueError("valor inválido '%s'" % x)
        return int(x)

    vals = set()
    for part in field.split(","):
        if not part:
            raise ValueError("campo vacío")
        step = 1
        has_step = "/" in part
        if has_step:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) < 1:
                raise ValueError("paso inválido")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            x, y = part.split("-", 1)
            a, b = conv(x), conv(y)
        else:
            a = conv(part)
            b = hi if has_step else a
        if a < lo or b > hi or a > b:
            raise ValueError("fuera de rango (%d-%d)" % (lo, hi))
        vals.update(range(a, b + 1, step))
    return vals


@functools.lru_cache(maxsize=512)
def parse_cron(expr):
    expr = " ".join(str(expr).split())
    if expr.lower() == "@reboot":
        raise ValueError("@reboot no es soportado (usá un job manual)")
    first = expr.split(" ", 1)[0].lower()
    if first in MACROS:
        expr = MACROS[first]
    f = expr.split(" ")
    if len(f) != 5:
        raise ValueError("la expresión cron debe tener 5 campos")
    dow = _parse_field(f[4], 0, 7, DOW_NAMES)
    if 7 in dow:
        dow.discard(7)
        dow.add(0)
    return {
        "min": _parse_field(f[0], 0, 59), "hour": _parse_field(f[1], 0, 23),
        "dom": _parse_field(f[2], 1, 31), "mon": _parse_field(f[3], 1, 12, MON_NAMES),
        "dow": dow, "dom_star": f[2].startswith("*"), "dow_star": f[4].startswith("*"),
    }


def _cron_day_ok(sp, d):
    dom_ok = d.day in sp["dom"]
    dow_ok = ((d.weekday() + 1) % 7) in sp["dow"]
    if sp["dom_star"] and sp["dow_star"]:
        return True
    if sp["dom_star"]:
        return dow_ok
    if sp["dow_star"]:
        return dom_ok
    return dom_ok or dow_ok


def next_cron(sp, after):
    d = datetime.fromtimestamp(after).replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = d + timedelta(days=366 * 5)
    while d < limit:
        if d.month not in sp["mon"]:
            d = datetime(d.year + (d.month == 12), d.month % 12 + 1, 1)
            continue
        if not _cron_day_ok(sp, d):
            d = datetime(d.year, d.month, d.day) + timedelta(days=1)
            continue
        if d.hour not in sp["hour"]:
            d = d.replace(minute=0) + timedelta(hours=1)
            continue
        if d.minute not in sp["min"]:
            d += timedelta(minutes=1)
            continue
        return d.timestamp()
    return None


def parse_times(v):
    if isinstance(v, str):
        v = [x for x in re.split(r"[,\s;]+", v) if x]
    out = set()
    for t in v or []:
        m = TIME_RE.match(str(t).strip())
        if not m:
            raise ValueError("Hora inválida '%s' (formato HH:MM)" % t)
        h, mi, s = int(m.group(1)), int(m.group(2)), m.group(3)
        out.add("%02d:%02d" % (h, mi) + (":%02d" % int(s) if s and int(s) else ""))
    return sorted(out)


def parse_weekdays(v):
    if isinstance(v, str):
        v = [x for x in re.split(r"[,\s;]+", v) if x]
    out = set()
    for x in v or []:
        try:
            n = int(x)
        except (TypeError, ValueError):
            raise ValueError("Día de semana inválido '%s'" % x)
        if n < 0 or n > 6:
            raise ValueError("Día de semana fuera de rango (0=Lun .. 6=Dom)")
        out.add(n)
    return sorted(out) if out else list(range(7))


def next_daily(times, weekdays, after):
    base = datetime.fromtimestamp(after)
    tl = []
    for t in times:
        p = [int(x) for x in t.split(":")]
        tl.append(dtime(p[0], p[1], p[2] if len(p) > 2 else 0))
    tl.sort()
    for off in range(0, 9):
        day = (base + timedelta(days=off)).date()
        if day.weekday() not in weekdays:
            continue
        for t in tl:
            ts = datetime.combine(day, t).timestamp()
            if ts > after:
                return ts
    return None


def compute_next(j, after):
    st = j["schedule_type"]
    if st == "interval":
        return after + max(1, int(j["interval_seconds"]))
    if st == "daily":
        wd = [int(x) for x in str(j["weekdays"] or "0,1,2,3,4,5,6").split(",") if x != ""]
        return next_daily(parse_times(j["times"]), wd, after)
    if st == "cron":
        return next_cron(parse_cron(j["cron_expr"]), after)
    return None


def describe_schedule(j):
    st = j["schedule_type"]
    if st == "interval":
        n = int(j["interval_seconds"])
        if n == 1:
            return "Cada segundo"
        if n % 3600 == 0:
            return "Cada %d h" % (n // 3600)
        if n % 60 == 0:
            return "Cada %d min" % (n // 60)
        return "Cada %d s" % n
    if st == "daily":
        wd = [int(x) for x in str(j["weekdays"] or "").split(",") if x != ""]
        label = "todos los días" if len(wd) in (0, 7) else ", ".join(DAYN[i] for i in wd)
        return "A las %s · %s" % (", ".join(str(j["times"]).split(",")), label)
    return "Cron: %s" % j["cron_expr"]


# ----------------------------------------------------------------------------
# Validación de jobs / rutas
# ----------------------------------------------------------------------------
def resolve_path(p):
    p = os.path.expanduser(str(p))
    if not os.path.isabs(p):
        p = os.path.join(BASE_DIR, p)
    return os.path.normpath(p)


def validate_job(d, check_exists=True):
    def s(k, default=""):
        v = d.get(k, default)
        return ("" if v is None else str(v)).strip()

    def i(k, default, lo, hi):
        v = d.get(k, default)
        if v is None or v == "":
            v = default
        try:
            v = int(float(v))
        except (TypeError, ValueError):
            raise ValueError("Valor numérico inválido en '%s'" % k)
        if v < lo or v > hi:
            raise ValueError("'%s' debe estar entre %d y %d" % (k, lo, hi))
        return v

    def b(k, default):
        v = d.get(k, default)
        if isinstance(v, str):
            return 1 if v.lower() in ("1", "true", "on", "yes", "si", "sí") else 0
        return 1 if v else 0

    out = {}
    out["name"] = s("name")
    if not out["name"] or len(out["name"]) > 100:
        raise ValueError("El nombre es obligatorio (máx. 100 caracteres)")
    out["kind"] = s("kind", "python") or "python"
    if out["kind"] not in ("python", "shell"):
        raise ValueError("Tipo inválido (python/shell)")
    out["script"] = s("script")
    if not out["script"]:
        raise ValueError("La ruta del script es obligatoria")
    out["args"] = s("args")
    out["interpreter"] = s("interpreter")
    out["cwd"] = s("cwd")
    if out["kind"] == "python":
        try:
            shlex.split(out["args"])
        except ValueError as e:
            raise ValueError("Argumentos inválidos: %s" % e)
        if check_exists:
            path = resolve_path(out["script"])
            if not os.path.isfile(path):
                raise ValueError("No existe el script: %s" % path)
    else:
        out["args"] = ""
    if out["cwd"] and check_exists and not os.path.isdir(resolve_path(out["cwd"])):
        raise ValueError("No existe el directorio de trabajo: %s" % resolve_path(out["cwd"]))

    st = s("schedule_type", "interval")
    if st not in ("interval", "daily", "cron"):
        raise ValueError("Tipo de programación inválido")
    out["schedule_type"] = st
    out["interval_seconds"] = None
    out["times"] = None
    out["weekdays"] = None
    out["cron_expr"] = None
    if st == "interval":
        out["interval_seconds"] = i("interval_seconds", 60, 1, 31536000)
    elif st == "daily":
        times = parse_times(d.get("times"))
        if not times:
            raise ValueError("Indicá al menos una hora (HH:MM)")
        out["times"] = ",".join(times)
        out["weekdays"] = ",".join(str(x) for x in parse_weekdays(d.get("weekdays")))
    else:
        expr = " ".join(s("cron_expr").split())
        if not expr:
            raise ValueError("Indicá la expresión cron")
        try:
            parse_cron(expr)
        except ValueError as e:
            raise ValueError("Cron inválido: %s" % e)
        out["cron_expr"] = expr

    out["notify"] = s("notify", "none") or "none"
    if out["notify"] not in ("none", "fail", "always"):
        raise ValueError("Valor de notificación inválido")
    out["alert_after"] = i("alert_after", 60, 0, 10 ** 7)
    out["kill_after"] = i("kill_after", 0, 0, 10 ** 7)
    out["allow_overlap"] = b("allow_overlap", 0)
    out["enabled"] = b("enabled", 1)
    return out


JOB_COLS = ["name", "kind", "script", "args", "interpreter", "cwd", "schedule_type", "interval_seconds",
            "times", "weekdays", "cron_expr", "enabled", "notify", "alert_after", "kill_after", "allow_overlap"]


# ----------------------------------------------------------------------------
# Telegram (cola persistente con reintentos)
# ----------------------------------------------------------------------------
TG_WAKE = threading.Event()


def tg_configured():
    return bool(get_setting("tg_token") and get_setting("tg_chat"))


def tg_send_raw(token, chat, text):
    """Devuelve (estado, detalle, retry_after). estado: ok | net | rate | perm"""
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    data = urllib.parse.urlencode({"chat_id": chat, "text": text[:4096],
                                   "disable_web_page_preview": "true"}).encode()
    try:
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            body = json.loads(r.read().decode("utf-8", "replace") or "{}")
        if body.get("ok"):
            return "ok", "", 0
        return "perm", str(body.get("description", "respuesta inválida")), 0
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8", "replace") or "{}")
        except Exception:
            body = {}
        desc = body.get("description") or ("HTTP %s" % e.code)
        if e.code == 429:
            ra = int((body.get("parameters") or {}).get("retry_after", 5) or 5)
            return "rate", desc, ra
        if e.code >= 500:
            return "net", desc, 0
        return "perm", desc, 0
    except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
        return "net", str(getattr(e, "reason", e)), 0
    except Exception as e:
        return "net", str(e), 0


def tg_enqueue(text):
    if get_setting("tg_enabled") != "1" or not tg_configured():
        return False
    try:
        ex("INSERT INTO outbox(created,text) VALUES(?,?)", (time.time(), text[:4000]))
        ex("DELETE FROM outbox WHERE id NOT IN (SELECT id FROM outbox ORDER BY id DESC LIMIT 500)")
        TG_WAKE.set()
        return True
    except Exception:
        return False


def tg_sender_loop():
    delay = 0
    while not STOP.is_set():
        TG_WAKE.clear()
        try:
            ex("DELETE FROM outbox WHERE created < ?", (time.time() - 86400,))
            row = q1("SELECT * FROM outbox ORDER BY id LIMIT 1")
            if not row:
                TG_WAKE.wait(5)
                continue
            if get_setting("tg_enabled") != "1" or not tg_configured():
                TG_WAKE.wait(10)
                continue
            st, detail, ra = tg_send_raw(get_setting("tg_token"), get_setting("tg_chat"), row["text"])
            if st == "ok":
                ex("DELETE FROM outbox WHERE id=?", (row["id"],))
                set_setting("tg_last_error", "")
                delay = 0
                continue
            set_setting("tg_last_error", "%s: %s" % (time.strftime("%H:%M:%S"), detail))
            att = row["attempts"] + 1
            if st == "perm" and att >= 3:
                ex("DELETE FROM outbox WHERE id=?", (row["id"],))  # mensaje imposible de entregar
                continue
            ex("UPDATE outbox SET attempts=?, last_error=? WHERE id=?", (att, detail[:200], row["id"]))
            delay = max(ra, min(60, 3 * 2 ** min(att, 5))) if st != "perm" else 10
            STOP.wait(delay)
        except Exception:
            STOP.wait(5)


def fmt_dur(s):
    s = float(s or 0)
    if s < 60:
        return "%.1fs" % s
    m, sec = divmod(int(s), 60)
    if m < 60:
        return "%dm %02ds" % (m, sec)
    h, m = divmod(m, 60)
    return "%dh %02dm" % (h, m)


def tail_text(txt, n):
    txt = (txt or "").strip()
    return txt if len(txt) <= n else "…" + txt[-n:]


# ----------------------------------------------------------------------------
# Telemetría del host
# ----------------------------------------------------------------------------
class Telemetry:
    def __init__(self):
        self.prev_cpu = None
        self.prev_net = None
        self.latest = {}
        self.ncpu = os.cpu_count() or 1
        if psutil:
            try:
                psutil.cpu_percent(interval=None)
            except Exception:
                pass

    @staticmethod
    def _proc_cpu():
        with open("/proc/stat") as f:
            vals = [int(x) for x in f.readline().split()[1:]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return sum(vals), idle

    @staticmethod
    def _meminfo():
        d = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                d[k] = int(v.split()[0]) * 1024
        return d

    def _cpu(self, load1):
        try:
            if psutil:
                return float(psutil.cpu_percent(interval=None))
            tot, idle = self._proc_cpu()
            prev, self.prev_cpu = self.prev_cpu, (tot, idle)
            if prev and tot > prev[0]:
                return max(0.0, min(100.0, 100.0 * (1 - (idle - prev[1]) / float(tot - prev[0]))))
        except Exception:
            pass
        if load1 is not None:   # aproximación (p. ej. macOS sin psutil)
            return max(0.0, min(100.0, 100.0 * load1 / self.ncpu))
        return None

    def _mem(self):
        try:
            if psutil:
                vm, sw = psutil.virtual_memory(), psutil.swap_memory()
                return vm.percent, vm.available / 1048576.0, sw.percent, vm.total
            m = self._meminfo()
            tot, av = m["MemTotal"], m.get("MemAvailable", m.get("MemFree", 0))
            st, sf = m.get("SwapTotal", 0), m.get("SwapFree", 0)
            return 100.0 * (tot - av) / tot, av / 1048576.0, (100.0 * (st - sf) / st if st else 0.0), tot
        except Exception:
            return None, None, None, None

    def _net(self, now):
        try:
            if psutil:
                c = psutil.net_io_counters()
                rx, tx = c.bytes_recv, c.bytes_sent
            else:
                rx = tx = 0
                with open("/proc/net/dev") as f:
                    for line in list(f)[2:]:
                        name, _, rest = line.partition(":")
                        if name.strip() == "lo":
                            continue
                        p = rest.split()
                        rx += int(p[0])
                        tx += int(p[8])
            prev, self.prev_net = self.prev_net, (now, rx, tx)
            if prev and now > prev[0]:
                dt = now - prev[0]
                return max(0, rx - prev[1]) / 1024.0 / dt, max(0, tx - prev[2]) / 1024.0 / dt
        except Exception:
            pass
        return None, None

    def _rss(self):
        try:
            if psutil:
                return psutil.Process().memory_info().rss / 1048576.0
            with open("/proc/self/statm") as f:
                return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1048576.0
        except Exception:
            return None

    def sample(self, running):
        now = time.time()
        try:
            l1, l5, l15 = os.getloadavg()
        except (OSError, AttributeError):
            l1 = l5 = l15 = None
        cpu = self._cpu(l1)
        mem_pct, mem_av, swap_pct, mem_tot = self._mem()
        try:
            du = shutil.disk_usage(BASE_DIR)
            disk_pct, disk_free = 100.0 * du.used / du.total, du.free / 1073741824.0
        except Exception:
            disk_pct = disk_free = None
        rx, tx = self._net(now)
        s = {"ts": now, "cpu": cpu, "load1": l1, "load5": l5, "load15": l15, "mem_pct": mem_pct,
             "mem_avail_mb": mem_av, "swap_pct": swap_pct, "disk_pct": disk_pct, "disk_free_gb": disk_free,
             "rx_kbps": rx, "tx_kbps": tx, "running": running, "proc_rss_mb": self._rss()}
        self.latest = dict(s, mem_total_mb=(mem_tot / 1048576.0 if mem_tot else None), cores=self.ncpu)
        return s

    def host_info(self):
        up = None
        try:
            if psutil:
                up = time.time() - psutil.boot_time()
            else:
                with open("/proc/uptime") as f:
                    up = float(f.read().split()[0])
        except Exception:
            pass
        return {"hostname": HOSTNAME, "platform": platform.platform(), "python": platform.python_version(),
                "cores": self.ncpu, "uptime": up, "psutil": bool(psutil), "base_dir": BASE_DIR,
                "db": DB_PATH, "version": VERSION, "server_started": START_TS}


TELE = Telemetry()


def telemetry_loop(sched):
    while not STOP.is_set():
        try:
            s = TELE.sample(len(sched.running))
            ex("INSERT OR REPLACE INTO metrics(ts,cpu,load1,load5,load15,mem_pct,mem_avail_mb,swap_pct,disk_pct,"
               "disk_free_gb,rx_kbps,tx_kbps,running,proc_rss_mb) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (s["ts"], s["cpu"], s["load1"], s["load5"], s["load15"], s["mem_pct"], s["mem_avail_mb"],
                s["swap_pct"], s["disk_pct"], s["disk_free_gb"], s["rx_kbps"], s["tx_kbps"], s["running"],
                s["proc_rss_mb"]))
        except Exception:
            pass
        STOP.wait(max(1, get_int("metrics_interval")))


def maintenance_loop():
    last_ckpt = 0
    while not STOP.is_set():
        try:
            now = time.time()
            ex("DELETE FROM runs WHERE started < ? AND status != 'running'", (now - get_int("retention_days") * 86400,))
            ex("DELETE FROM metrics WHERE ts < ?", (now - get_int("metrics_retention_days") * 86400,))
            if now - last_ckpt > 86400:
                last_ckpt = now
                with WLOCK:
                    db().execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
        STOP.wait(3600)


# ----------------------------------------------------------------------------
# Ejecución de procesos
# ----------------------------------------------------------------------------
class Tail:
    """Buffer acotado: conserva los últimos N bytes."""

    def __init__(self, cap):
        self.buf = bytearray()
        self.cap = cap
        self.truncated = False
        self.lock = threading.Lock()

    def add(self, chunk):
        with self.lock:
            self.buf.extend(chunk)
            if len(self.buf) > self.cap:
                del self.buf[:len(self.buf) - self.cap]
                self.truncated = True

    def text(self):
        with self.lock:
            return self.buf.decode("utf-8", "replace")


def pump(stream, tail):
    try:
        while True:
            data = stream.read1(65536) if hasattr(stream, "read1") else stream.read(65536)
            if not data:
                break
            tail.add(data)
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def kill_proc(proc, force=False):
    if proc is None:
        return
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL if force else signal.SIGTERM)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill() if force else proc.terminate()
        except Exception:
            pass


def build_command(j):
    if j["kind"] == "shell":
        cwd = resolve_path(j["cwd"]) if j["cwd"] else os.path.expanduser("~")
        return j["script"], True, cwd, j["script"]
    path = resolve_path(j["script"])
    interp = os.path.expanduser(j["interpreter"]) if j["interpreter"] else sys.executable
    argv = [interp, "-u", path] + shlex.split(j["args"] or "")
    cwd = resolve_path(j["cwd"]) if j["cwd"] else os.path.dirname(path)
    return argv, False, cwd, " ".join(shlex.quote(a) for a in argv)


class RunCtx:
    def __init__(self, run_id, job, started, cap):
        self.run_id, self.job, self.job_id, self.started = run_id, job, job["id"], started
        self.proc = None
        self.alerted = False
        self.reason = None
        self.kill_at = None
        self.out, self.err = Tail(cap), Tail(cap)
        self.thread = None


class Scheduler:
    def __init__(self):
        self.jobs = {}
        self.lock = threading.RLock()
        self.rlock = threading.Lock()
        self.running = {}
        self.wake = threading.Event()
        self.last_notify = {}

    # --- carga / CRUD --------------------------------------------------------
    def _from_row(self, row, keep=None):
        row = dict(row)
        row["next_run"] = None
        row["skipped"] = keep.get("skipped", 0) if keep else 0
        if row["enabled"]:
            try:
                row["next_run"] = compute_next(row, time.time())
            except Exception:
                row["next_run"] = None
        return row

    def load_all(self):
        rows = q("SELECT * FROM jobs ORDER BY id")
        with self.lock:
            self.jobs = {r["id"]: self._from_row(r) for r in rows}
        self.wake.set()

    def add_job(self, data):
        v = validate_job(data)
        jid = ex("INSERT INTO jobs(%s,created) VALUES(%s,?)" % (",".join(JOB_COLS), ",".join("?" * len(JOB_COLS))),
                 [v[c] for c in JOB_COLS] + [time.time()])
        self._reload_one(jid)
        return jid

    def update_job(self, jid, data):
        if jid not in self.jobs:
            raise ApiError(404, "Job inexistente")
        v = validate_job(data)
        ex("UPDATE jobs SET %s WHERE id=?" % ",".join("%s=?" % c for c in JOB_COLS), [v[c] for c in JOB_COLS] + [jid])
        self._reload_one(jid)

    def _reload_one(self, jid):
        row = q1("SELECT * FROM jobs WHERE id=?", (jid,))
        with self.lock:
            if row:
                self.jobs[jid] = self._from_row(row, self.jobs.get(jid))
        self.wake.set()

    def delete_job(self, jid):
        with self.lock:
            if jid not in self.jobs:
                raise ApiError(404, "Job inexistente")
            del self.jobs[jid]
        with self.rlock:
            ctxs = [c for c in self.running.values() if c.job_id == jid]
        for c in ctxs:
            self.kill_run(c, "deleted")
        ex("DELETE FROM jobs WHERE id=?", (jid,))
        self.wake.set()

    def set_enabled(self, jid, enabled):
        if jid not in self.jobs:
            raise ApiError(404, "Job inexistente")
        ex("UPDATE jobs SET enabled=? WHERE id=?", (1 if enabled else 0, jid))
        self._reload_one(jid)

    def snapshot(self):
        with self.lock:
            jobs = [dict(j) for j in self.jobs.values()]
        with self.rlock:
            run_by_job = {}
            for c in self.running.values():
                run_by_job.setdefault(c.job_id, c.run_id)
        for j in jobs:
            j["schedule_text"] = describe_schedule(j)
            j["running_run"] = run_by_job.get(j["id"])
        return jobs

    # --- ejecución ------------------------------------------------------------
    def run_loop(self):
        while not STOP.is_set():
            self.wake.clear()
            now = time.time()
            due, nxt = [], now + 1.0
            with self.lock:
                for j in self.jobs.values():
                    nr = j["next_run"]
                    if not j["enabled"] or nr is None:
                        continue
                    if nr <= now:
                        due.append(j)
                    elif nr < nxt:
                        nxt = nr
            for j in due:
                try:
                    self.fire(j, now)
                except Exception:
                    traceback.print_exc()
            self.wake.wait(max(0.005, min(nxt - time.time(), 1.0)))

    def fire(self, j, now):
        with self.lock:
            if j["schedule_type"] == "interval":
                iv = max(1, int(j["interval_seconds"]))
                nn = j["next_run"] + iv
                j["next_run"] = nn if nn > now else now + iv   # sin "catch-up"
            else:
                j["next_run"] = compute_next(j, now)
            snap = dict(j)
        rid, why = self.start_run(snap, "schedule")
        if why == "already_running":
            with self.lock:
                j["skipped"] = j.get("skipped", 0) + 1
        elif why == "limit":
            ex("INSERT INTO runs(job_id,job_name,trigger,started,finished,duration,status,stderr) "
               "VALUES(?,?,?,?,?,0,'skipped',?)",
               (j["id"], j["name"], "schedule", now, now, "Omitida: límite de ejecuciones concurrentes alcanzado"))

    def start_run(self, job, trigger):
        now = time.time()
        with self.rlock:
            if not job["allow_overlap"] and any(c.job_id == job["id"] for c in self.running.values()):
                return None, "already_running"
            if len(self.running) >= get_int("max_concurrent"):
                return None, "limit"
            rid = ex("INSERT INTO runs(job_id,job_name,trigger,started,status) VALUES(?,?,?,?,'running')",
                     (job["id"], job["name"], trigger, now))
            ctx = RunCtx(rid, dict(job), now, get_int("max_output_kb") * 1024)
            self.running[rid] = ctx
        ctx.thread = threading.Thread(target=self.execute, args=(ctx,), daemon=True, name="run-%d" % rid)
        ctx.thread.start()
        return rid, None

    def run_now(self, jid):
        with self.lock:
            j = self.jobs.get(jid)
            snap = dict(j) if j else None
        if not snap:
            raise ApiError(404, "Job inexistente")
        rid, why = self.start_run(snap, "manual")
        if why == "already_running":
            raise ApiError(409, "El job ya está en ejecución")
        if why == "limit":
            raise ApiError(429, "Límite de ejecuciones concurrentes alcanzado")
        return rid

    def kill_run(self, ctx, reason):
        ctx.reason = reason
        ctx.kill_at = time.time()
        kill_proc(ctx.proc, False)

    def kill_by_id(self, run_id):
        with self.rlock:
            ctx = self.running.get(run_id)
        if not ctx:
            raise ApiError(404, "La ejecución no está activa")
        self.kill_run(ctx, "manual")

    def execute(self, ctx):
        j = ctx.job
        code, status, cmdline = None, "error", ""
        try:
            argv, shell, cwd, cmdline = build_command(j)
            env = os.environ.copy()
            env.update({"PYTHONUNBUFFERED": "1", "PYSCHED_JOB_ID": str(j["id"]), "PYSCHED_RUN_ID": str(ctx.run_id)})
            kw = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=env)
            if os.name == "posix":
                kw["start_new_session"] = True
            proc = subprocess.Popen(argv, shell=shell, **kw)
            ctx.proc = proc
            ex("UPDATE runs SET pid=?, cmd=? WHERE id=?", (proc.pid, cmdline[:2000], ctx.run_id))
            if ctx.reason:  # kill pedido antes de tener proceso
                kill_proc(proc, False)
            ths = [threading.Thread(target=pump, args=(proc.stdout, ctx.out), daemon=True),
                   threading.Thread(target=pump, args=(proc.stderr, ctx.err), daemon=True)]
            for t in ths:
                t.start()
            code = proc.wait()
            for t in ths:
                t.join(3)
            if ctx.reason == "timeout":
                status = "timeout"
            elif ctx.reason in ("manual", "deleted"):
                status = "killed"
            elif ctx.reason == "shutdown":
                status = "aborted"
            else:
                status = "success" if code == 0 else "failed"
        except Exception as e:
            status = "error"
            ctx.err.add(("No se pudo ejecutar: %s: %s\n" % (type(e).__name__, e)).encode("utf-8", "replace"))
        finished = time.time()
        dur = finished - ctx.started
        try:
            ex("UPDATE runs SET finished=?, duration=?, status=?, exit_code=?, stdout=?, stderr=?, truncated=?, "
               "alerted=? WHERE id=?",
               (finished, dur, status, code, ctx.out.text(), ctx.err.text(),
                1 if (ctx.out.truncated or ctx.err.truncated) else 0, 1 if ctx.alerted else 0, ctx.run_id))
            ex("UPDATE jobs SET last_run=?, last_status=? WHERE id=?", (ctx.started, status, j["id"]))
            with self.lock:
                if j["id"] in self.jobs:
                    self.jobs[j["id"]]["last_run"] = ctx.started
                    self.jobs[j["id"]]["last_status"] = status
        except Exception:
            traceback.print_exc()
        finally:
            with self.rlock:
                self.running.pop(ctx.run_id, None)
            close_db()
        try:
            self.notify_finished(ctx, status, code, dur)
        except Exception:
            traceback.print_exc()

    def notify_finished(self, ctx, status, code, dur):
        j = ctx.job
        if ctx.alerted and get_setting("tg_alert_long") == "1":
            tg_enqueue("%s [%s] Job «%s» (run #%d) terminó tras %s con estado %s"
                       % ("✅" if status == "success" else "❌", HOSTNAME, j["name"], ctx.run_id, fmt_dur(dur), status))
        mode = j["notify"]
        if mode == "none" or (mode == "fail" and status == "success"):
            return
        now = time.time()
        if now - self.last_notify.get(j["id"], 0) < 60 and not ctx.alerted:
            return  # anti-flood: máx. 1 mensaje de logs por minuto y job
        self.last_notify[j["id"]] = now
        icon = "✅" if status == "success" else "❌"
        head = "%s [%s] %s · run #%d\nEstado: %s · exit: %s · duración: %s" % (
            icon, HOSTNAME, j["name"], ctx.run_id, status, code, fmt_dur(dur))
        err, out = ctx.err.text().strip(), ctx.out.text().strip()
        msg = head
        if err:
            msg += "\n\n── stderr ──\n" + tail_text(err, 1700)
        if out:
            msg += "\n\n── stdout ──\n" + tail_text(out, 1700)
        tg_enqueue(msg)

    def monitor_loop(self):
        while not STOP.wait(1.0):
            try:
                now = time.time()
                with self.rlock:
                    ctxs = list(self.running.values())
                for c in ctxs:
                    el = now - c.started
                    j = c.job
                    if j["kill_after"] and c.reason is None and el > j["kill_after"]:
                        self.kill_run(c, "timeout")
                    if c.kill_at and c.proc is not None and now - c.kill_at > 5 and c.proc.poll() is None:
                        kill_proc(c.proc, True)
                        c.kill_at = None
                    aa = j["alert_after"]
                    if aa and not c.alerted and el > aa:
                        c.alerted = True
                        ex("UPDATE runs SET alerted=1 WHERE id=?", (c.run_id,))
                        if get_setting("tg_alert_long") == "1":
                            tg_enqueue("⏱️ [%s] ALERTA: el job «%s» lleva %s ejecutándose (umbral %s)\n"
                                       "Run #%d · PID %s · inicio %s"
                                       % (HOSTNAME, j["name"], fmt_dur(el), fmt_dur(aa), c.run_id,
                                          c.proc.pid if c.proc else "?",
                                          datetime.fromtimestamp(c.started).strftime("%Y-%m-%d %H:%M:%S")))
            except Exception:
                traceback.print_exc()

    def shutdown(self):
        with self.rlock:
            ctxs = list(self.running.values())
        for c in ctxs:
            self.kill_run(c, "shutdown")
        deadline = time.time() + 8
        for c in ctxs:
            if c.thread:
                c.thread.join(max(0.1, deadline - time.time()))
        for c in ctxs:
            if c.thread and c.thread.is_alive() and c.proc is not None:
                kill_proc(c.proc, True)


SCHED = Scheduler()


# ----------------------------------------------------------------------------
# Importador de crontab
# ----------------------------------------------------------------------------
REDIR_RE = re.compile(r"\s*(?:\d*>>?\s*\S+|&>>?\s*\S+|\d*>&\d+)\s*$")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")


def read_crontab():
    try:
        p = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=10)
    except FileNotFoundError:
        raise ApiError(400, "No se encontró el comando 'crontab' en este sistema (pegá el contenido manualmente)")
    except subprocess.TimeoutExpired:
        raise ApiError(500, "crontab -l no respondió")
    if p.returncode != 0:
        if "no crontab" in (p.stderr or "").lower():
            return ""
        raise ApiError(400, (p.stderr or "crontab -l falló").strip())
    return p.stdout


def command_to_job(cmd):
    """Convierte la parte de comando de una línea cron en campos de job."""
    cmd = cmd.replace("\\%", "%").strip()
    cwd = ""
    m = re.match(r"^cd\s+(\S+)\s*&&\s*(.+)$", cmd)
    if m:
        cwd, cmd = m.group(1).strip("'\""), m.group(2).strip()
    while True:
        new = REDIR_RE.sub("", cmd)
        if new == cmd:
            break
        cmd = new.strip()
    if not cwd:
        cwd = "~"   # cron ejecuta en $HOME
    if not cmd:
        raise ValueError("comando vacío")
    if re.search(r"[|;&`<>]|\$\(", cmd):
        return {"kind": "shell", "script": cmd, "args": "", "interpreter": "", "cwd": cwd}
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return {"kind": "shell", "script": cmd, "args": "", "interpreter": "", "cwd": cwd}
    if len(toks) >= 2 and os.path.basename(toks[0]).lower().startswith("python") and toks[1].endswith(".py"):
        return {"kind": "python", "script": toks[1], "args": " ".join(shlex.quote(t) for t in toks[2:]),
                "interpreter": toks[0], "cwd": cwd}
    return {"kind": "shell", "script": cmd, "args": "", "interpreter": "", "cwd": cwd}


def parse_crontab(text):
    items, names = [], set(j["name"] for j in SCHED.snapshot())
    existing = set((j["cron_expr"], j["script"], j["args"]) for j in SCHED.snapshot() if j["schedule_type"] == "cron")
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or ENV_RE.match(line):
            continue
        it = {"line": n, "raw": raw, "ok": False, "error": "", "duplicate": False}
        try:
            if line.startswith("@"):
                parts = line.split(None, 1)
                if len(parts) < 2:
                    raise ValueError("línea incompleta")
                expr, cmd = parts[0], parts[1]
            else:
                parts = line.split(None, 5)
                if len(parts) < 6:
                    raise ValueError("línea incompleta")
                expr, cmd = " ".join(parts[:5]), parts[5]
            parse_cron(expr)
            jf = command_to_job(cmd)
            base = os.path.splitext(os.path.basename(jf["script"].split()[0] if jf["kind"] == "shell"
                                                     else jf["script"]))[0] or "cron-job"
            name, k = base, 2
            while name in names:
                name, k = "%s-%d" % (base, k), k + 1
            names.add(name)
            it.update(jf)
            it.update({"name": name, "schedule_type": "cron", "cron_expr": expr, "enabled": True,
                       "notify": "none", "alert_after": 60, "kill_after": 0, "allow_overlap": False})
            it["duplicate"] = (expr, jf["script"], jf["args"]) in existing
            if jf["kind"] == "python" and not os.path.isfile(resolve_path(jf["script"])):
                it["warning"] = "El script no existe en esta ruta: %s" % resolve_path(jf["script"])
            it["ok"] = True
        except ValueError as e:
            it["error"] = str(e)
        items.append(it)
    return items


def import_items(items):
    created, errors = [], []
    for it in items:
        try:
            data = dict(it)
            data["schedule_type"] = "cron"
            jid = SCHED.add_job_nocheck(data)
            created.append({"id": jid, "name": data.get("name")})
        except ValueError as e:
            errors.append({"name": it.get("name", "?"), "error": str(e)})
    return created, errors


def _add_job_nocheck(self, data):
    v = validate_job(data, check_exists=False)
    jid = ex("INSERT INTO jobs(%s,created) VALUES(%s,?)" % (",".join(JOB_COLS), ",".join("?" * len(JOB_COLS))),
             [v[c] for c in JOB_COLS] + [time.time()])
    self._reload_one(jid)
    return jid


Scheduler.add_job_nocheck = _add_job_nocheck


# ----------------------------------------------------------------------------
# HTTP / API
# ----------------------------------------------------------------------------
class ApiError(Exception):
    def __init__(self, code, msg):
        Exception.__init__(self, msg)
        self.code, self.msg = code, msg


def mask_token(t):
    return ("•" * 8 + t[-4:]) if len(t) > 4 else ""


def settings_public():
    d = {k: get_setting(k) for k in DEFAULTS if k != "tg_token"}
    d["tg_token"] = mask_token(get_setting("tg_token"))
    d["tg_pending"] = (q1("SELECT COUNT(*) n FROM outbox") or {}).get("n", 0)
    return d


def save_settings(body):
    ints = {"retention_days": (1, 3650), "metrics_retention_days": (1, 365), "metrics_interval": (1, 300),
            "max_concurrent": (1, 500), "max_output_kb": (1, 10240)}
    upd = {}
    for k, (lo, hi) in ints.items():
        if k in body:
            try:
                v = int(float(body[k]))
            except (TypeError, ValueError):
                raise ApiError(400, "Valor inválido en %s" % k)
            if v < lo or v > hi:
                raise ApiError(400, "%s debe estar entre %d y %d" % (k, lo, hi))
            upd[k] = str(v)
    for k in ("tg_enabled", "tg_alert_long"):
        if k in body:
            upd[k] = "1" if body[k] in (True, 1, "1", "true", "on") else "0"
    if "tg_chat" in body:
        upd["tg_chat"] = str(body["tg_chat"]).strip()
    if "tg_token" in body:
        t = str(body["tg_token"]).strip()
        if not t.startswith("•"):
            upd["tg_token"] = t
    for k, v in upd.items():
        set_setting(k, v)
    if upd.get("tg_enabled") == "1" or "tg_token" in upd or "tg_chat" in upd:
        TG_WAKE.set()


def get_run_full(rid):
    r = q1("SELECT * FROM runs WHERE id=?", (rid,))
    if not r:
        raise ApiError(404, "Ejecución inexistente")
    with SCHED.rlock:
        ctx = SCHED.running.get(rid)
    if ctx and r["status"] == "running":
        r["stdout"], r["stderr"] = ctx.out.text(), ctx.err.text()
        r["truncated"] = 1 if (ctx.out.truncated or ctx.err.truncated) else 0
        r["alerted"] = 1 if ctx.alerted else 0
        r["duration"] = time.time() - r["started"]
    return r


def list_runs(qs):
    where, args = [], []
    if qs.get("job_id", [""])[0].isdigit():
        where.append("job_id=?")
        args.append(int(qs["job_id"][0]))
    st = qs.get("status", [""])[0]
    if st:
        where.append("status=?")
        args.append(st)
    try:
        limit = max(1, min(500, int(qs.get("limit", ["100"])[0])))
    except ValueError:
        limit = 100
    sql = ("SELECT id,job_id,job_name,trigger,started,finished,duration,status,exit_code,pid,alerted,truncated,"
           "length(stdout) out_len, length(stderr) err_len FROM runs %s ORDER BY id DESC LIMIT ?"
           % ("WHERE " + " AND ".join(where) if where else ""))
    rows = q(sql, args + [limit])
    now = time.time()
    for r in rows:
        if r["status"] == "running":
            r["duration"] = now - r["started"]
    return rows


def get_metrics(qs):
    try:
        minutes = max(1, min(60 * 24 * 30, int(qs.get("minutes", ["60"])[0])))
    except ValueError:
        minutes = 60
    rows = q("SELECT * FROM metrics WHERE ts>=? ORDER BY ts", (time.time() - minutes * 60,))
    maxp = 400
    if len(rows) > maxp:
        step = len(rows) / float(maxp)
        rows = [rows[int(i * step)] for i in range(maxp)]
    cols = ["ts", "cpu", "load1", "mem_pct", "swap_pct", "disk_pct", "rx_kbps", "tx_kbps", "running"]
    return {c: [r[c] for r in rows] for c in cols}


def state():
    now = time.time()
    with SCHED.rlock:
        running = [{"run_id": c.run_id, "job_id": c.job_id, "name": c.job["name"], "started": c.started,
                    "elapsed": now - c.started, "alerted": c.alerted} for c in SCHED.running.values()]
    return {"now": now, "host": TELE.host_info(), "metrics": TELE.latest, "jobs": SCHED.snapshot(),
            "running": running,
            "telegram": {"enabled": get_setting("tg_enabled") == "1", "configured": tg_configured(),
                         "pending": (q1("SELECT COUNT(*) n FROM outbox") or {}).get("n", 0),
                         "last_error": get_setting("tg_last_error")}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PySched/" + VERSION
    timeout = 30

    def log_message(self, *a):
        pass

    def finish(self):
        close_db()
        try:
            super().finish()
        except Exception:
            pass

    # ---- utilidades --------------------------------------------------------
    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False, default=str))

    def _guard(self, method):
        if AUTH:
            h = self.headers.get("Authorization", "")
            ok = False
            if h.startswith("Basic "):
                try:
                    got = base64.b64decode(h[6:]).decode("utf-8")
                    ok = hmac.compare_digest(got.encode(), AUTH.encode())
                except Exception:
                    ok = False
            if not ok:
                self._send(401, '{"error":"autenticación requerida"}',
                           extra={"WWW-Authenticate": 'Basic realm="PySched"'})
                return False
        host = (self.headers.get("Host", "") or "").lower()
        hostname = host.rsplit(":", 1)[0].strip("[]") if not host.startswith("[") else host.split("]")[0].strip("[")
        if not AUTH and BIND_HOST in ("127.0.0.1", "localhost", "::1"):
            if hostname not in ("localhost", "127.0.0.1", "::1"):
                self._json(403, {"error": "Host no permitido"})
                return False
        if method != "GET":
            if self.headers.get("X-Requested-With") != "pysched":
                self._json(403, {"error": "Falta cabecera X-Requested-With"})
                return False
            origin = self.headers.get("Origin")
            if origin and urllib.parse.urlparse(origin).netloc.lower() != host:
                self._json(403, {"error": "Origen no permitido"})
                return False
        return True

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 2 * 1024 * 1024:
            self.close_connection = True
            raise ApiError(413, "Cuerpo demasiado grande")
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return {}
        try:
            d = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ApiError(400, "JSON inválido")
        if not isinstance(d, dict):
            raise ApiError(400, "Se esperaba un objeto JSON")
        return d

    def _route(self, method):
        try:
            body = self._read_body() if method in ("POST", "PUT") else {}
            if method == "DELETE" and int(self.headers.get("Content-Length") or 0):
                self._read_body()
            if not self._guard(method):
                return
            u = urllib.parse.urlparse(self.path)
            path = u.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(u.query)
            if method == "GET" and path == "/":
                return self._send(200, INDEX_HTML, "text/html; charset=utf-8")
            if path.startswith("/api/"):
                return self._json(200, self._api(method, path, qs, body))
            raise ApiError(404, "No encontrado")
        except ApiError as e:
            self._json(e.code, {"error": e.msg})
        except ValueError as e:
            self._json(400, {"error": str(e)})
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception as e:
            traceback.print_exc()
            try:
                self._json(500, {"error": "Error interno: %s" % e})
            except Exception:
                self.close_connection = True

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PUT(self):
        self._route("PUT")

    def do_DELETE(self):
        self._route("DELETE")

    # ---- API ---------------------------------------------------------------
    def _api(self, method, path, qs, body):
        m = None
        if path == "/api/state" and method == "GET":
            return state()
        if path == "/api/jobs" and method == "POST":
            return {"id": SCHED.add_job(body)}
        m = re.match(r"^/api/jobs/(\d+)$", path)
        if m:
            jid = int(m.group(1))
            if method == "PUT":
                SCHED.update_job(jid, body)
                return {"ok": True}
            if method == "DELETE":
                SCHED.delete_job(jid)
                return {"ok": True}
        m = re.match(r"^/api/jobs/(\d+)/(run|enable|disable)$", path)
        if m and method == "POST":
            jid, act = int(m.group(1)), m.group(2)
            if act == "run":
                return {"run_id": SCHED.run_now(jid)}
            SCHED.set_enabled(jid, act == "enable")
            return {"ok": True}
        if path == "/api/runs" and method == "GET":
            return list_runs(qs)
        m = re.match(r"^/api/runs/(\d+)$", path)
        if m and method == "GET":
            return get_run_full(int(m.group(1)))
        m = re.match(r"^/api/runs/(\d+)/kill$", path)
        if m and method == "POST":
            SCHED.kill_by_id(int(m.group(1)))
            return {"ok": True}
        m = re.match(r"^/api/jobs/(\d+)/runs$", path)
        if m and method == "DELETE":
            ex("DELETE FROM runs WHERE job_id=? AND status != 'running'", (int(m.group(1)),))
            return {"ok": True}
        if path == "/api/metrics" and method == "GET":
            return get_metrics(qs)
        if path == "/api/settings":
            if method == "POST":
                save_settings(body)
            return settings_public()
        if path == "/api/telegram/test" and method == "POST":
            tok = str(body.get("tg_token", "") or "").strip()
            if not tok or tok.startswith("•"):
                tok = get_setting("tg_token")
            chat = str(body.get("tg_chat", "") or "").strip() or get_setting("tg_chat")
            if not tok or not chat:
                raise ApiError(400, "Falta el token del bot o el chat id")
            st, detail, _ = tg_send_raw(tok, chat, "✅ PySched [%s]: mensaje de prueba" % HOSTNAME)
            if st != "ok":
                raise ApiError(502, "Telegram respondió: %s" % (detail or st))
            return {"ok": True}
        if path == "/api/crontab/preview" and method in ("GET", "POST"):
            text = body.get("text") if method == "POST" and body.get("text") else None
            if text is None:
                text = read_crontab()
            return {"items": parse_crontab(str(text)), "source": "texto" if method == "POST" and body.get("text")
                    else "crontab -l"}
        if path == "/api/crontab/import" and method == "POST":
            items = body.get("items")
            if not isinstance(items, list) or not items:
                raise ApiError(400, "No hay jobs para importar")
            created, errors = import_items([i for i in items if isinstance(i, dict)])
            return {"created": created, "errors": errors}
        raise ApiError(404, "Endpoint inexistente")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        pass  # clientes que cortan la conexión: ignorar


# ----------------------------------------------------------------------------
# Interfaz web (HTML/CSS/JS embebido, sin CDN)
# ----------------------------------------------------------------------------
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PySched</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--tx:#1b1f24;--mut:#6b7280;--bd:#e3e6ea;--pri:#2563eb;--ok:#16a34a;--bad:#dc2626;--warn:#d97706;--run:#0891b2;--gr:#6b7280}
@media(prefers-color-scheme:dark){:root{--bg:#0f1216;--card:#171b21;--tx:#e6e8eb;--mut:#8b93a0;--bd:#2a3039;--pri:#5b8cff;--ok:#34d399;--bad:#f87171;--warn:#fbbf24;--run:#22d3ee;--gr:#8b93a0}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--tx)}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding:10px 18px;background:var(--card);border-bottom:1px solid var(--bd);position:sticky;top:0;z-index:5}
header h1{font-size:17px;margin:0 8px 0 0}nav{display:flex;gap:4px;flex-wrap:wrap}
nav button{background:none;border:0;padding:7px 12px;border-radius:7px;color:var(--mut);cursor:pointer;font:inherit}
nav button.on{background:var(--pri);color:#fff}.gauges{margin-left:auto;display:flex;gap:14px;color:var(--mut);font-size:12.5px;flex-wrap:wrap}
.gauges b{color:var(--tx)}main{padding:16px 18px;max-width:1300px;margin:auto}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:14px;margin-bottom:14px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--bd);vertical-align:middle}
th{font-size:12px;color:var(--mut);font-weight:600;text-transform:uppercase;letter-spacing:.03em}tr:last-child td{border-bottom:0}
.tw{overflow-x:auto}code,pre{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}
.btn{background:var(--card);color:var(--tx);border:1px solid var(--bd);border-radius:7px;padding:5px 10px;cursor:pointer;font:inherit}
.btn:hover{border-color:var(--pri)}.btn.p{background:var(--pri);border-color:var(--pri);color:#fff}.btn.d{color:var(--bad)}.btn.s{padding:3px 8px;font-size:12.5px}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;color:#fff;background:var(--gr)}
.b-success{background:var(--ok)}.b-failed,.b-error{background:var(--bad)}.b-running{background:var(--run)}.b-timeout{background:var(--warn)}
.muted{color:var(--mut)}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.grow{flex:1}
input,select,textarea{font:inherit;background:var(--bg);color:var(--tx);border:1px solid var(--bd);border-radius:7px;padding:6px 8px;max-width:100%}
textarea{width:100%;font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
label{display:block;font-size:12.5px;color:var(--mut);margin:10px 0 3px}label.i{display:inline-flex;gap:6px;align-items:center;color:var(--tx);margin:6px 12px 0 0}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.5);display:none;align-items:flex-start;justify-content:center;padding:30px 12px;overflow:auto;z-index:20}
.modal.on{display:flex}.box{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;width:min(720px,100%)}.box.w{width:min(1000px,100%)}
.box h2{margin:0 0 6px;font-size:17px}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 14px}@media(max-width:640px){.grid2{grid-template-columns:1fr}}
pre{background:var(--bg);border:1px solid var(--bd);border-radius:8px;padding:10px;max-height:55vh;overflow:auto;white-space:pre-wrap;word-break:break-word;margin:6px 0}
.chip{display:inline-flex;gap:4px;align-items:center;background:var(--bg);border:1px solid var(--bd);border-radius:99px;padding:2px 4px 2px 10px;margin:3px 4px 0 0}
.chip button{border:0;background:none;color:var(--mut);cursor:pointer}
.tabs{display:flex;gap:6px;margin-bottom:6px}#toast{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:50}
#toast div{background:var(--tx);color:var(--bg);padding:9px 14px;border-radius:8px;max-width:360px}#toast .e{background:var(--bad);color:#fff}
#offline{display:none;background:var(--warn);color:#000;text-align:center;padding:5px;font-weight:600}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:14px}.kpi{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:10px 12px}
.kpi small{color:var(--mut);display:block;font-size:12px}.kpi b{font-size:20px}.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:14px}
canvas{width:100%;height:170px;display:block}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--gr);margin-right:6px}
.dot.on{background:var(--ok)}.dot.run{background:var(--run)}.dot.bad{background:var(--bad)}
</style></head><body>
<div id="offline">Sin conexión con el servidor — reintentando…</div>
<header><h1>⏱ PySched</h1>
<nav id="nav"><button data-t="jobs" class="on">Jobs</button><button data-t="runs">Ejecuciones</button><button data-t="tele">Telemetría</button><button data-t="imp">Importar crontab</button><button data-t="cfg">Configuración</button></nav>
<div class="gauges" id="gauges"></div></header>
<main>
<section id="t-jobs"><div class="row" style="margin-bottom:10px"><button class="btn p" onclick="openJob()">+ Nuevo job</button><span class="muted" id="jobsInfo"></span></div>
<div class="card tw"><table><thead><tr><th></th><th>Nombre</th><th>Comando</th><th>Horario</th><th>Próxima</th><th>Última</th><th></th></tr></thead><tbody id="jobsBody"></tbody></table></div></section>
<section id="t-runs" hidden><div class="row" style="margin-bottom:10px"><select id="rJob" onchange="loadRuns()"><option value="">Todos los jobs</option></select>
<select id="rSt" onchange="loadRuns()"><option value="">Todos los estados</option><option>running</option><option>success</option><option>failed</option><option>timeout</option><option>killed</option><option>error</option><option>skipped</option><option>orphaned</option><option>aborted</option></select>
<button class="btn" onclick="loadRuns()">↻</button></div>
<div class="card tw"><table><thead><tr><th>#</th><th>Job</th><th>Inicio</th><th>Duración</th><th>Estado</th><th>Exit</th><th>Origen</th><th></th></tr></thead><tbody id="runsBody"></tbody></table></div></section>
<section id="t-tele" hidden><div class="row" style="margin-bottom:10px"><select id="tRange" onchange="loadMetrics()"><option value="15">15 min</option><option value="60" selected>1 hora</option><option value="360">6 horas</option><option value="1440">24 horas</option><option value="10080">7 días</option></select></div>
<div class="kpis" id="kpis"></div><div class="charts"><div class="card"><b>CPU usada (%)</b><canvas id="c_cpu"></canvas></div><div class="card"><b>Memoria usada (%)</b><canvas id="c_mem"></canvas></div>
<div class="card"><b>Load average (1 min)</b><canvas id="c_load"></canvas></div><div class="card"><b>Red (KB/s) ↓ rx / ↑ tx</b><canvas id="c_net"></canvas></div>
<div class="card"><b>Jobs en ejecución</b><canvas id="c_run"></canvas></div><div class="card"><b>Disco usado (%)</b><canvas id="c_disk"></canvas></div></div></section>
<section id="t-imp" hidden><div class="card"><p style="margin-top:0">Lee tu crontab actual (<code>crontab -l</code>) o pegá el contenido de uno. PySched <b>no modifica</b> tu crontab: cuando termines de importar, comentá/eliminá esas líneas para evitar ejecuciones dobles.</p>
<div class="row"><button class="btn p" onclick="previewCron()">Leer crontab -l</button><button class="btn" onclick="previewCron(true)">Analizar texto pegado</button></div>
<textarea id="cronText" rows="5" placeholder="*/5 * * * * /usr/bin/python3 /home/user/script.py --flag >> /tmp/log 2>&1" style="margin-top:10px"></textarea></div>
<div class="card tw" id="impCard" hidden><table><thead><tr><th><input type="checkbox" id="impAll" onchange="impToggle(this.checked)"></th><th>Cron</th><th>Nombre</th><th>Tipo</th><th>Comando</th><th>Estado</th></tr></thead><tbody id="impBody"></tbody></table>
<div class="row" style="margin-top:10px"><button class="btn p" onclick="doImport()">Importar seleccionados</button><label class="i"><input type="checkbox" id="impOff"> importar deshabilitados</label></div></div></section>
<section id="t-cfg" hidden><div class="card" style="max-width:720px"><h2 style="margin-top:0">Telegram</h2>
<label>Token del bot (BotFather)</label><input id="s_tok" style="width:100%" autocomplete="off"><label>Chat ID (usuario, grupo o @canal)</label><input id="s_chat" style="width:100%" placeholder="-1001234567890">
<div style="margin-top:8px"><label class="i"><input type="checkbox" id="s_en"> Enviar mensajes por Telegram</label><label class="i"><input type="checkbox" id="s_alert"> Alertar si un job supera su umbral de duración</label></div>
<div class="row" style="margin-top:10px"><button class="btn" onclick="testTg()">Enviar mensaje de prueba</button><span class="muted" id="tgInfo"></span></div>
<h2 style="margin-top:22px">Retención y límites</h2><div class="grid2"><div><label>Días de historial de ejecuciones</label><input type="number" id="s_ret" min="1"></div><div><label>Días de métricas</label><input type="number" id="s_mret" min="1"></div>
<div><label>Intervalo de telemetría (s)</label><input type="number" id="s_mint" min="1"></div><div><label>Máx. jobs concurrentes</label><input type="number" id="s_conc" min="1"></div><div><label>Máx. salida guardada por stream (KB)</label><input type="number" id="s_out" min="1"></div></div>
<div style="margin-top:14px"><button class="btn p" onclick="saveCfg()">Guardar</button></div></div></section>
</main>
<div class="modal" id="mJob"><div class="box"><h2 id="mJobT">Job</h2>
<div class="grid2"><div><label>Nombre</label><input id="f_name" style="width:100%"></div><div><label>Tipo</label><select id="f_kind" onchange="kindCh()"><option value="python">Script Python</option><option value="shell">Comando shell</option></select></div></div>
<label id="f_scl">Ruta del script (relativa a la carpeta de PySched)</label><input id="f_script" style="width:100%" placeholder="scripts/backup.py">
<div class="grid2" id="f_pyopts"><div><label>Argumentos</label><input id="f_args" style="width:100%"></div><div><label>Intérprete (opcional)</label><input id="f_interp" style="width:100%" placeholder="vacío = el de PySched"></div></div>
<label>Directorio de trabajo (opcional; por defecto la carpeta del script)</label><input id="f_cwd" style="width:100%">
<label>Programación</label><select id="f_st" onchange="stCh()"><option value="interval">Cada N segundos / minutos / horas</option><option value="daily">A las HH:MM (una o varias veces al día)</option><option value="cron">Expresión cron</option></select>
<div id="s_interval" class="row" style="margin-top:8px">Cada <input type="number" id="f_iv" min="1" value="1" style="width:100px"><select id="f_ivu"><option value="1">segundos</option><option value="60" selected>minutos</option><option value="3600">horas</option></select></div>
<div id="s_daily" style="margin-top:8px" hidden><div class="row"><input type="time" id="f_time" value="02:00"><button class="btn s" type="button" onclick="addTime()">+ agregar hora</button><span class="muted">una hora = 1 vez por día; varias = varias veces</span></div><div id="f_times"></div>
<div style="margin-top:6px" id="f_wd"></div></div>
<div id="s_cron" style="margin-top:8px" hidden><input id="f_cron" style="width:100%" placeholder="*/5 * * * *   |   0 2 * * 1-5   |   @daily"></div>
<div class="grid2"><div><label>Alertar si dura más de (s, 0 = nunca)</label><input type="number" id="f_alert" min="0" value="60"></div><div><label>Matar si dura más de (s, 0 = nunca)</label><input type="number" id="f_kill" min="0" value="0"></div></div>
<label>Enviar logs por Telegram</label><select id="f_notify"><option value="none">Nunca</option><option value="fail">Solo si falla</option><option value="always">Siempre</option></select>
<div style="margin-top:8px"><label class="i"><input type="checkbox" id="f_ovl"> permitir solapamiento</label><label class="i"><input type="checkbox" id="f_en" checked> habilitado</label></div>
<div class="row" style="margin-top:16px"><button class="btn p" onclick="saveJob()">Guardar</button><button class="btn" onclick="closeM('mJob')">Cancelar</button></div></div></div>
<div class="modal" id="mRun"><div class="box w"><div class="row"><h2 class="grow" id="mRunT">Ejecución</h2><button class="btn s d" id="mRunKill" onclick="killRun()">Detener</button><button class="btn s" onclick="closeM('mRun')">Cerrar</button></div>
<div class="muted" id="mRunI"></div><b>stderr</b><pre id="mRunE"></pre><b>stdout</b><pre id="mRunO"></pre></div></div>
<div id="toast"></div>
<script>
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let S={jobs:[],running:[]},tab='jobs',editId=null,times=[],curRun=null,impItems=[];
const DN=['Lun','Mar','Mié','Jue','Vie','Sáb','Dom'];
async function api(p,m='GET',b){const r=await fetch(p,{method:m,headers:{'Content-Type':'application/json','X-Requested-With':'pysched'},body:b?JSON.stringify(b):undefined});let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||('HTTP '+r.status));return d}
function toast(m,e){const d=document.createElement('div');if(e)d.className='e';d.textContent=m;$('#toast').appendChild(d);setTimeout(()=>d.remove(),e?6000:3000)}
const ft=t=>t?new Date(t*1000).toLocaleString():'—';
function fd(s){s=+s||0;if(s<60)return s.toFixed(1)+'s';const m=Math.floor(s/60);if(m<60)return m+'m '+String(Math.floor(s%60)).padStart(2,'0')+'s';return Math.floor(m/60)+'h '+String(m%60).padStart(2,'0')+'m'}
function rel(t){if(!t)return '—';const d=t-S.now;const a=Math.abs(d);const x=a<60?Math.round(a)+'s':a<3600?Math.round(a/60)+'min':a<86400?(a/3600).toFixed(1)+'h':Math.round(a/86400)+'d';return d>=0?'en '+x:'hace '+x}
const bd=s=>'<span class="badge b-'+esc(s)+'">'+esc(s||'—')+'</span>';
const n1=(v,u='')=>v==null?'—':(+v).toFixed(1)+u;
function closeM(id){$('#'+id).classList.remove('on');if(id=='mRun')curRun=null}
$('#nav').onclick=e=>{const t=e.target.dataset.t;if(!t)return;tab=t;$$('#nav button').forEach(b=>b.classList.toggle('on',b===e.target));$$('main>section').forEach(s=>s.hidden=s.id!=='t-'+t);if(t=='runs')loadRuns();if(t=='tele'){loadMetrics()}if(t=='cfg')loadCfg()};
async function refresh(){try{S=await api('/api/state');$('#offline').style.display='none';render()}catch(e){$('#offline').style.display='block'}}
function render(){const m=S.metrics||{};$('#gauges').innerHTML='<span>CPU <b>'+n1(m.cpu,'%')+'</b> (libre '+(m.cpu==null?'—':n1(100-m.cpu,'%'))+')</span><span>RAM libre <b>'+(m.mem_avail_mb==null?'—':Math.round(m.mem_avail_mb)+' MB')+'</b></span><span>Disco <b>'+n1(m.disk_pct,'%')+'</b></span><span>Load <b>'+n1(m.load1)+'</b></span><span>Ejecutando <b>'+S.running.length+'</b></span><span>Telegram <b>'+(S.telegram.enabled&&S.telegram.configured?(S.telegram.pending?S.telegram.pending+' en cola':'ok'):'off')+'</b></span>';
$('#jobsInfo').textContent=S.jobs.length+' jobs · host '+S.host.hostname;
$('#jobsBody').innerHTML=S.jobs.map(j=>{const cls=j.running_run?'run':!j.enabled?'':(['failed','error','timeout'].includes(j.last_status)?'bad':'on');
const cmd=j.kind=='shell'?j.script:j.script+(j.args?' '+j.args:'');
return '<tr><td><span class="dot '+cls+'"></span></td><td><b>'+esc(j.name)+'</b>'+(j.enabled?'':' <span class="muted">(pausado)</span>')+(j.running_run?' '+bd('running'):'')+'</td><td><code>'+esc(cmd)+'</code></td><td>'+esc(j.schedule_text)+'</td><td title="'+ft(j.next_run)+'">'+(j.enabled?rel(j.next_run):'—')+'</td><td>'+bd(j.last_status)+' <span class="muted">'+rel(j.last_run)+'</span></td>'+
'<td style="white-space:nowrap"><button class="btn s" title="Ejecutar ahora" onclick="runJob('+j.id+')">▶</button> <button class="btn s" title="Historial" onclick="hist('+j.id+')">☰</button> <button class="btn s" onclick="openJob('+j.id+')">✎</button> <button class="btn s" title="'+(j.enabled?'Pausar':'Reanudar')+'" onclick="tog('+j.id+','+(j.enabled?0:1)+')">'+(j.enabled?'⏸':'⏵')+'</button> <button class="btn s d" onclick="delJob('+j.id+')">🗑</button></td></tr>'}).join('')||'<tr><td colspan="7" class="muted">Sin jobs. Creá uno o importá tu crontab.</td></tr>';
if(tab=='tele')kpis();if(curRun)refreshRun()}
async function runJob(id){try{await api('/api/jobs/'+id+'/run','POST');toast('Job lanzado');refresh()}catch(e){toast(e.message,1)}}
async function tog(id,en){try{await api('/api/jobs/'+id+(en?'/enable':'/disable'),'POST');refresh()}catch(e){toast(e.message,1)}}
async function delJob(id){const j=S.jobs.find(x=>x.id==id);if(!confirm('¿Eliminar "'+j.name+'" y su historial?'))return;try{await api('/api/jobs/'+id,'DELETE');refresh()}catch(e){toast(e.message,1)}}
function hist(id){document.querySelector('[data-t=runs]').click();$('#rJob').value=id;loadRuns()}
function kindCh(){const sh=$('#f_kind').value=='shell';$('#f_pyopts').hidden=sh;$('#f_scl').textContent=sh?'Comando shell':'Ruta del script (relativa a la carpeta de PySched)'}
function stCh(){const v=$('#f_st').value;$('#s_interval').hidden=v!='interval';$('#s_daily').hidden=v!='daily';$('#s_cron').hidden=v!='cron'}
function drawTimes(){$('#f_times').innerHTML=times.map((t,i)=>'<span class="chip">'+esc(t)+'<button type="button" onclick="times.splice('+i+',1);drawTimes()">✕</button></span>').join('')}
function addTime(){const v=$('#f_time').value;if(!v)return;if(!times.includes(v))times.push(v);times.sort();drawTimes()}
function drawWd(sel){$('#f_wd').innerHTML=DN.map((d,i)=>'<label class="i"><input type="checkbox" class="wd" value="'+i+'" '+(sel.includes(i)?'checked':'')+'>'+d+'</label>').join('')}
function openJob(id){editId=id||null;const j=id?S.jobs.find(x=>x.id==id):null;$('#mJobT').textContent=j?'Editar job':'Nuevo job';
$('#f_name').value=j?j.name:'';$('#f_kind').value=j?j.kind:'python';$('#f_script').value=j?j.script:'';$('#f_args').value=j?j.args:'';$('#f_interp').value=j?j.interpreter:'';$('#f_cwd').value=j?j.cwd:'';
$('#f_st').value=j?j.schedule_type:'interval';let iv=j&&j.interval_seconds||60,u=iv%3600==0?3600:iv%60==0?60:1;$('#f_iv').value=iv/u;$('#f_ivu').value=u;
times=j&&j.times?j.times.split(','):[];drawTimes();drawWd(j&&j.weekdays?j.weekdays.split(',').map(Number):[0,1,2,3,4,5,6]);$('#f_cron').value=j&&j.cron_expr||'';
$('#f_alert').value=j?j.alert_after:60;$('#f_kill').value=j?j.kill_after:0;$('#f_notify').value=j?j.notify:'none';$('#f_ovl').checked=j?!!j.allow_overlap:false;$('#f_en').checked=j?!!j.enabled:true;kindCh();stCh();$('#mJob').classList.add('on')}
async function saveJob(){const b={name:$('#f_name').value,kind:$('#f_kind').value,script:$('#f_script').value,args:$('#f_args').value,interpreter:$('#f_interp').value,cwd:$('#f_cwd').value,schedule_type:$('#f_st').value,
interval_seconds:Math.round(+$('#f_iv').value*+$('#f_ivu').value),times:times,weekdays:$$('.wd:checked').map(x=>+x.value),cron_expr:$('#f_cron').value,alert_after:+$('#f_alert').value,kill_after:+$('#f_kill').value,notify:$('#f_notify').value,allow_overlap:$('#f_ovl').checked,enabled:$('#f_en').checked};
if(b.schedule_type=='daily'&&!times.length&&$('#f_time').value){times.push($('#f_time').value);b.times=times}
try{if(editId)await api('/api/jobs/'+editId,'PUT',b);else await api('/api/jobs','POST',b);closeM('mJob');toast('Job guardado');refresh()}catch(e){toast(e.message,1)}}
async function loadRuns(){try{const js=S.jobs,sel=$('#rJob'),cur=sel.value;sel.innerHTML='<option value="">Todos los jobs</option>'+js.map(j=>'<option value="'+j.id+'">'+esc(j.name)+'</option>').join('');sel.value=cur;
const r=await api('/api/runs?limit=150&job_id='+encodeURIComponent(sel.value)+'&status='+encodeURIComponent($('#rSt').value));
$('#runsBody').innerHTML=r.map(x=>'<tr><td>'+x.id+'</td><td>'+esc(x.job_name)+'</td><td>'+ft(x.started)+'</td><td>'+fd(x.duration)+(x.alerted?' ⚠️':'')+'</td><td>'+bd(x.status)+'</td><td>'+(x.exit_code==null?'—':x.exit_code)+'</td><td class="muted">'+esc(x.trigger)+'</td><td><button class="btn s" onclick="openRun('+x.id+')">Logs</button></td></tr>').join('')||'<tr><td colspan="8" class="muted">Sin ejecuciones</td></tr>'}catch(e){toast(e.message,1)}}
async function openRun(id){curRun=id;$('#mRun').classList.add('on');await refreshRun()}
async function refreshRun(){if(!curRun)return;try{const r=await api('/api/runs/'+curRun);$('#mRunT').textContent='Run #'+r.id+' · '+r.job_name;$('#mRunI').innerHTML=bd(r.status)+' · inicio '+ft(r.started)+' · duración '+fd(r.duration)+' · exit '+(r.exit_code==null?'—':r.exit_code)+' · pid '+(r.pid||'—')+(r.truncated?' · <b>salida truncada (se muestran los últimos bytes)</b>':'')+'<br><code>'+esc(r.cmd||'')+'</code>';
$('#mRunE').textContent=r.stderr||'(vacío)';$('#mRunO').textContent=r.stdout||'(vacío)';$('#mRunKill').style.display=r.status=='running'?'':'none'}catch(e){}}
async function killRun(){if(!curRun||!confirm('¿Detener esta ejecución?'))return;try{await api('/api/runs/'+curRun+'/kill','POST');toast('Señal enviada')}catch(e){toast(e.message,1)}}
function kpis(){const m=S.metrics||{};const k=[['CPU usada',n1(m.cpu,'%')],['CPU disponible',m.cpu==null?'—':n1(100-m.cpu,'%')],['Núcleos',m.cores||'—'],['RAM libre',m.mem_avail_mb==null?'—':Math.round(m.mem_avail_mb)+' MB'],['RAM total',m.mem_total_mb==null?'—':Math.round(m.mem_total_mb)+' MB'],['Swap usada',n1(m.swap_pct,'%')],['Disco libre',n1(m.disk_free_gb,' GB')],['Load 1/5/15',[m.load1,m.load5,m.load15].map(v=>v==null?'—':(+v).toFixed(2)).join(' / ')],['Uptime host',S.host.uptime?fd(S.host.uptime):'—'],['RAM de PySched',n1(m.proc_rss_mb,' MB')]];
$('#kpis').innerHTML=k.map(x=>'<div class="kpi"><small>'+x[0]+'</small><b>'+x[1]+'</b></div>').join('')}
function chart(id,ts,series,max){const c=$('#'+id),r=devicePixelRatio||1,w=c.clientWidth,h=170;c.width=w*r;c.height=h*r;const g=c.getContext('2d');g.scale(r,r);const css=getComputedStyle(document.body);g.clearRect(0,0,w,h);
const all=series.flatMap(s=>s.d.filter(v=>v!=null));if(!ts.length||!all.length){g.fillStyle=css.getPropertyValue('--mut');g.fillText('Sin datos',10,20);return}
let mx=max||Math.max(1,...all)*1.1,mn=0,p=28,x0=ts[0],x1=ts[ts.length-1]||x0+1;g.strokeStyle=css.getPropertyValue('--bd');g.fillStyle=css.getPropertyValue('--mut');g.font='11px system-ui';
for(let i=0;i<=4;i++){const y=8+(h-8-18)*i/4;g.beginPath();g.moveTo(p,y);g.lineTo(w-4,y);g.stroke();g.fillText((mx-(mx-mn)*i/4).toFixed(mx<10?1:0),0,y+4)}
g.fillText(new Date(x0*1000).toLocaleTimeString(),p,h-3);const e=new Date(x1*1000).toLocaleTimeString();g.fillText(e,w-g.measureText(e).width-4,h-3);
series.forEach(s=>{g.strokeStyle=s.c;g.lineWidth=1.6;g.beginPath();let st=false;s.d.forEach((v,i)=>{if(v==null){st=false;return}const x=p+(w-p-4)*(ts[i]-x0)/Math.max(1,x1-x0),y=8+(h-26)*(1-(v-mn)/(mx-mn));if(!st){g.moveTo(x,y);st=true}else g.lineTo(x,y)});g.stroke()})}
async function loadMetrics(){try{const d=await api('/api/metrics?minutes='+$('#tRange').value),css=getComputedStyle(document.body),c=n=>css.getPropertyValue(n).trim();kpis();
chart('c_cpu',d.ts,[{d:d.cpu,c:c('--pri')}],100);chart('c_mem',d.ts,[{d:d.mem_pct,c:c('--ok')},{d:d.swap_pct,c:c('--warn')}],100);chart('c_load',d.ts,[{d:d.load1,c:c('--run')}]);
chart('c_net',d.ts,[{d:d.rx_kbps,c:c('--ok')},{d:d.tx_kbps,c:c('--bad')}]);chart('c_run',d.ts,[{d:d.running,c:c('--pri')}]);chart('c_disk',d.ts,[{d:d.disk_pct,c:c('--warn')}],100)}catch(e){}}
async function previewCron(txt){try{const r=txt?await api('/api/crontab/preview','POST',{text:$('#cronText').value}):await api('/api/crontab/preview');impItems=r.items;
$('#impCard').hidden=false;$('#impAll').checked=true;$('#impBody').innerHTML=impItems.map((it,i)=>'<tr><td><input type="checkbox" class="ic" data-i="'+i+'" '+(it.ok&&!it.duplicate?'checked':'')+(it.ok?'':' disabled')+'></td><td><code>'+esc(it.cron_expr||'')+'</code></td><td>'+(it.ok?'<input value="'+esc(it.name)+'" onchange="impItems['+i+'].name=this.value">':'—')+'</td><td>'+esc(it.kind||'')+'</td><td><code>'+esc(it.ok?(it.script+(it.args?' '+it.args:'')):it.raw)+'</code></td><td>'+(it.ok?(it.duplicate?'<span class="badge b-timeout">ya importado</span>':'<span class="badge b-success">ok</span>')+(it.warning?'<div class="muted">'+esc(it.warning)+'</div>':''):'<span class="badge b-failed">'+esc(it.error)+'</span>')+'</td></tr>').join('')||'<tr><td colspan="6" class="muted">No hay entradas de cron para importar ('+esc(r.source)+')</td></tr>'}catch(e){toast(e.message,1)}}
function impToggle(v){$$('.ic:not(:disabled)').forEach(c=>c.checked=v)}
async function doImport(){const sel=$$('.ic:checked').map(c=>impItems[+c.dataset.i]);if(!sel.length)return toast('Nada seleccionado',1);if($('#impOff').checked)sel.forEach(s=>s.enabled=false);
try{const r=await api('/api/crontab/import','POST',{items:sel});toast(r.created.length+' jobs importados'+(r.errors.length?' · '+r.errors.length+' con error: '+r.errors.map(e=>e.name+': '+e.error).join('; '):''),r.errors.length>0);refresh();previewCron(false).catch(()=>{})}catch(e){toast(e.message,1)}}
async function loadCfg(){try{const s=await api('/api/settings');$('#s_tok').value=s.tg_token;$('#s_chat').value=s.tg_chat;$('#s_en').checked=s.tg_enabled=='1';$('#s_alert').checked=s.tg_alert_long=='1';$('#s_ret').value=s.retention_days;$('#s_mret').value=s.metrics_retention_days;$('#s_mint').value=s.metrics_interval;$('#s_conc').value=s.max_concurrent;$('#s_out').value=s.max_output_kb;
$('#tgInfo').textContent='En cola: '+s.tg_pending+(s.tg_last_error?' · último error: '+s.tg_last_error:'')}catch(e){toast(e.message,1)}}
const cfgBody=()=>({tg_token:$('#s_tok').value,tg_chat:$('#s_chat').value,tg_enabled:$('#s_en').checked,tg_alert_long:$('#s_alert').checked,retention_days:$('#s_ret').value,metrics_retention_days:$('#s_mret').value,metrics_interval:$('#s_mint').value,max_concurrent:$('#s_conc').value,max_output_kb:$('#s_out').value});
async function saveCfg(){try{await api('/api/settings','POST',cfgBody());toast('Configuración guardada');loadCfg()}catch(e){toast(e.message,1)}}
async function testTg(){try{await api('/api/telegram/test','POST',{tg_token:$('#s_tok').value,tg_chat:$('#s_chat').value});toast('Mensaje enviado ✔')}catch(e){toast(e.message,1)}}
refresh();setInterval(refresh,3000);setInterval(()=>{if(tab=='runs'&&!$('#mRun').classList.contains('on'))loadRuns();if(tab=='tele')loadMetrics()},5000);
</script></body></html>
"""


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
def main():
    global DB_PATH, BASE_DIR, AUTH, BIND_HOST
    ap = argparse.ArgumentParser(description="PySched - scheduler estilo AutoSys en un solo archivo")
    ap.add_argument("--host", default=os.environ.get("PYSCHED_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PYSCHED_PORT", "8787")))
    ap.add_argument("--db", default=os.environ.get("PYSCHED_DB", ""), help="ruta de la base SQLite")
    ap.add_argument("--base-dir", default=os.environ.get("PYSCHED_BASE", ""),
                    help="directorio base para rutas relativas de scripts")
    ap.add_argument("--auth", default=os.environ.get("PYSCHED_AUTH", ""), help="usuario:clave (HTTP Basic)")
    a = ap.parse_args()
    if a.base_dir:
        BASE_DIR = os.path.abspath(os.path.expanduser(a.base_dir))
    DB_PATH = os.path.abspath(os.path.expanduser(a.db)) if a.db else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "pysched.db")
    AUTH, BIND_HOST = a.auth, a.host
    if AUTH and ":" not in AUTH:
        ap.error("--auth debe tener el formato usuario:clave")

    init_db()
    SCHED.load_all()
    for target, name in ((SCHED.run_loop, "scheduler"), (SCHED.monitor_loop, "monitor"),
                         (tg_sender_loop, "telegram"), (maintenance_loop, "maintenance")):
        threading.Thread(target=target, daemon=True, name=name).start()
    threading.Thread(target=telemetry_loop, args=(SCHED,), daemon=True, name="telemetry").start()

    try:
        srv = Server((a.host, a.port), Handler)
    except OSError as e:
        print("No se pudo abrir %s:%d -> %s" % (a.host, a.port, e), file=sys.stderr)
        sys.exit(1)

    def _stop(signum=None, frame=None):
        if not STOP.is_set():
            STOP.set()
            threading.Thread(target=srv.shutdown, daemon=True).start()

    for sg in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sg, _stop)
        except Exception:
            pass

    print("PySched %s escuchando en http://%s:%d  (base: %s)" % (VERSION, a.host, a.port, BASE_DIR))
    print("DB: %s" % DB_PATH)
    if a.host not in ("127.0.0.1", "localhost", "::1") and not AUTH:
        print("⚠  Escuchás en una interfaz de red SIN autenticación: cualquiera puede ejecutar scripts. "
              "Usá --auth usuario:clave", file=sys.stderr)
    try:
        srv.serve_forever(poll_interval=0.5)
    finally:
        STOP.set()
        SCHED.wake.set()
        print("Deteniendo… (terminando jobs en ejecución)")
        SCHED.shutdown()
        srv.server_close()
        time.sleep(0.3)


if __name__ == "__main__":
    main()
