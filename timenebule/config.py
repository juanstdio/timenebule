# -*- coding: utf-8 -*-
"""Carga de configuración (INI). Sin dependencias externas.

Orden de búsqueda: --config, $TIMENEBULE_CONF, /etc/timenebule/timenebule.conf.
Si no hay archivo se usa el *modo desarrollo*: todo junto al código y sólo ese
directorio autorizado para ejecutar scripts.
"""
import configparser
import os
import re
from dataclasses import dataclass, field
from typing import List

DEFAULT_CONF_PATH = "/etc/timenebule/timenebule.conf"
DEFAULT_ENV = ["PATH", "LANG", "LANGUAGE", "LC_*", "TZ", "HOME", "USER", "LOGNAME", "TMPDIR"]
# Directorios que jamás pueden ser raíz de ejecución.
FORBIDDEN_ROOTS = {"/", "/etc", "/proc", "/sys", "/dev", "/boot", "/run", "/root", "/bin", "/sbin",
                   "/usr", "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/var", "/home"}


class ConfigError(Exception):
    pass


@dataclass
class Config:
    data_dir: str
    scripts_dir: str
    allowed_dirs: List[str]
    symlinks: str = "within"                # within | deny
    reject_world_writable: bool = True
    allow_shell_jobs: bool = False
    allowed_interpreters: List[str] = field(default_factory=lambda: ["python3"])
    allowed_commands: List[str] = field(default_factory=list)
    env_passthrough: List[str] = field(default_factory=lambda: list(DEFAULT_ENV))
    telegram_token_file: str = ""
    host: str = "127.0.0.1"
    port: int = 8787
    # [auth]
    session_idle_minutes: int = 30
    session_hours: int = 12
    secure_cookies: bool = False
    trust_proxy: bool = False
    sendmail_path: str = ""
    bootstrap_user: str = "admin"
    min_password_length: int = 12
    source: str = "defaults (modo desarrollo)"


def _split(v):
    return [x.strip() for x in re.split(r"[,\n]", v or "") if x.strip()]


def _bool(v, default):
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on", "si", "sí")


def _dirs(values, what):
    out = []
    for v in values:
        p = os.path.realpath(os.path.abspath(os.path.expanduser(v)))
        if p in FORBIDDEN_ROOTS:
            raise ConfigError("%s: '%s' no puede ser un directorio autorizado (demasiado amplio/sensible)" % (what, p))
        if p not in out:
            out.append(p)
    return out


def default_config():
    root = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return Config(data_dir=root, scripts_dir=root, allowed_dirs=[root])


def load_config(path=None):
    explicit = path or os.environ.get("TIMENEBULE_CONF") or os.environ.get("PYSCHED_CONF")
    path = explicit or (DEFAULT_CONF_PATH if os.path.isfile(DEFAULT_CONF_PATH) else None)
    cfg = default_config()
    if not path:
        return cfg
    cp = configparser.ConfigParser(interpolation=None)
    if not cp.read(path):
        raise ConfigError("No se pudo leer el archivo de configuración: %s" % path)
    g = lambda s, k, d=None: cp.get(s, k, fallback=d)  # noqa: E731
    cfg.source = path
    cfg.data_dir = os.path.realpath(os.path.abspath(os.path.expanduser(g("paths", "data_dir", cfg.data_dir))))
    cfg.scripts_dir = os.path.realpath(os.path.abspath(os.path.expanduser(
        g("paths", "scripts_dir", os.path.join(cfg.data_dir, "scripts")))))
    allowed = _split(g("paths", "allowed_dirs", cfg.scripts_dir))
    cfg.allowed_dirs = _dirs(allowed, "allowed_dirs")
    if cfg.scripts_dir not in cfg.allowed_dirs:
        cfg.allowed_dirs.insert(0, _dirs([cfg.scripts_dir], "scripts_dir")[0])
    cfg.symlinks = g("security", "symlinks", "within").strip().lower()
    if cfg.symlinks not in ("within", "deny"):
        raise ConfigError("[security] symlinks debe ser 'within' o 'deny'")
    cfg.reject_world_writable = _bool(g("security", "reject_world_writable"), True)
    cfg.allow_shell_jobs = _bool(g("security", "allow_shell_jobs"), False)
    if g("security", "allowed_interpreters") is not None:
        cfg.allowed_interpreters = _split(g("security", "allowed_interpreters"))
    cfg.allowed_commands = _split(g("security", "allowed_commands", ""))
    if g("security", "env_passthrough") is not None:
        cfg.env_passthrough = _split(g("security", "env_passthrough"))
    cfg.telegram_token_file = os.path.expanduser(g("security", "telegram_token_file", "").strip())
    cfg.host = g("server", "host", cfg.host).strip()
    try:
        cfg.port = int(g("server", "port", str(cfg.port)))
    except ValueError:
        raise ConfigError("[server] port inválido")
    def _int(sec, key, default, lo, hi):
        try:
            v = int(g(sec, key, str(default)))
        except ValueError:
            raise ConfigError("[%s] %s inválido" % (sec, key))
        if not lo <= v <= hi:
            raise ConfigError("[%s] %s debe estar entre %d y %d" % (sec, key, lo, hi))
        return v

    cfg.session_idle_minutes = _int("auth", "session_idle_minutes", cfg.session_idle_minutes, 1, 1440)
    cfg.session_hours = _int("auth", "session_hours", cfg.session_hours, 1, 720)
    cfg.min_password_length = _int("auth", "min_password_length", cfg.min_password_length, 8, 128)
    cfg.secure_cookies = _bool(g("auth", "secure_cookies"), False)
    cfg.trust_proxy = _bool(g("auth", "trust_proxy"), False)
    cfg.sendmail_path = os.path.expanduser(g("auth", "sendmail_path", "").strip())
    cfg.bootstrap_user = g("auth", "bootstrap_user", cfg.bootstrap_user).strip().lower() or "admin"
    return cfg
