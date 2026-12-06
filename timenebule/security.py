# -*- coding: utf-8 -*-
"""Políticas de seguridad de TimeNebule (Fase 1).

* No ejecutar como root.
* Validación estricta de rutas (canonicalización, traversal, symlinks, directorios autorizados).
* Planificación de comandos SIN shell por defecto.
* Entorno mínimo para los procesos hijos (no heredan secretos del servicio).
* Lectura segura de archivos de secretos.

Las validaciones se aplican en el backend (alta/edición del job) y de nuevo,
de forma autoritativa, justo antes de cada ejecución.
"""
import os
import re
import shlex
import shutil
import stat
import sys

SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"
MAX_PATH = 4096
_SHELL_META = re.compile(r"[|&;<>`\n]|\$\(|\$\{")


class PolicyError(ValueError):
    """La política de seguridad rechazó la ruta/comando."""


def assert_not_root():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise SystemExit("TimeNebule no debe ejecutarse como root. Usá el usuario dedicado 'timenebule' "
                         "(ver deploy/install.sh).")


def _real(p):
    return os.path.realpath(p)


def _under(path, root):
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


class PathPolicy:
    def __init__(self, cfg):
        self.cfg = cfg
        self.roots = [_real(d) for d in cfg.allowed_dirs]
        self.interpreters = {_real(sys.executable)}
        for i in cfg.allowed_interpreters:
            r = self._which_real(i)
            if r:
                self.interpreters.add(r)
        self.commands = set()
        for c in cfg.allowed_commands:
            r = self._which_real(c)
            if r:
                self.commands.add(r)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _which_real(p):
        p = os.path.expanduser(p.strip())
        found = p if os.sep in p else shutil.which(p, path=SAFE_PATH)
        return _real(found) if found and os.path.exists(found) else None

    def _deny_symlinks(self, lexical):
        for root in self.roots:
            if lexical == root or lexical.startswith(root + os.sep):
                rel = os.path.relpath(lexical, root)
                cur = root
                for part in ([] if rel == "." else rel.split(os.sep)):
                    cur = os.path.join(cur, part)
                    if os.path.islink(cur):
                        raise PolicyError("enlace simbólico no permitido: %s" % cur)
                return
        raise PolicyError("la ruta se alcanza a través de un enlace simbólico desde fuera de los "
                          "directorios autorizados")

    # ------------------------------------------------------------------ rutas
    def resolve(self, raw, base=None, must_exist=True, kind="file", need="r"):
        """Devuelve la ruta canónica (realpath) o lanza PolicyError.

        kind: 'file' | 'dir'.  need: combinación de 'r' (lectura) y 'x' (ejecución/acceso).
        """
        if not isinstance(raw, str) or not raw.strip():
            raise PolicyError("ruta vacía")
        raw = raw.strip()
        if "\x00" in raw:
            raise PolicyError("ruta inválida (byte nulo)")
        if len(raw) > MAX_PATH:
            raise PolicyError("ruta demasiado larga")
        raw = os.path.expanduser(raw)
        if ".." in raw.replace("\\", "/").split("/"):
            raise PolicyError("no se permiten componentes '..' en la ruta")
        joined = raw if os.path.isabs(raw) else os.path.join(base or self.cfg.scripts_dir, raw)
        lexical = os.path.normpath(joined)
        real = _real(lexical)
        if not any(_under(real, r) for r in self.roots):
            raise PolicyError("la ruta %s está fuera de los directorios autorizados (%s)"
                              % (real, ", ".join(self.roots) or "ninguno"))
        if self.cfg.symlinks == "deny":
            self._deny_symlinks(lexical)
        if must_exist:
            if not os.path.exists(real):
                raise PolicyError("no existe: %s" % real)
            if kind == "file" and not os.path.isfile(real):
                raise PolicyError("no es un archivo regular: %s" % real)
            if kind == "dir" and not os.path.isdir(real):
                raise PolicyError("no es un directorio: %s" % real)
            if "r" in need and not os.access(real, os.R_OK):
                raise PolicyError("sin permiso de lectura: %s" % real)
            if "x" in need and not os.access(real, os.X_OK):
                raise PolicyError("sin permiso de ejecución/acceso: %s" % real)
            if kind == "file" and self.cfg.reject_world_writable:
                if os.stat(real).st_mode & stat.S_IWOTH:
                    raise PolicyError("el archivo es escribible por cualquier usuario: %s" % real)
                pm = os.stat(os.path.dirname(real)).st_mode
                if pm & stat.S_IWOTH and not pm & stat.S_ISVTX:
                    raise PolicyError("el directorio contenedor es escribible por cualquier usuario: %s"
                                      % os.path.dirname(real))
        return real

    def check_script(self, raw, must_exist=True):
        return self.resolve(raw, must_exist=must_exist, kind="file", need="r")

    def check_cwd(self, raw, must_exist=True):
        return self.resolve(raw, must_exist=must_exist, kind="dir", need="x")

    def default_cwd(self):
        return self.resolve(self.cfg.scripts_dir, kind="dir", need="x")

    # ------------------------------------------------------------------ intérprete / comandos
    def check_interpreter(self, raw):
        if not raw or not raw.strip():
            return _real(sys.executable)
        real = self._which_real(raw)
        if real is None:
            raise PolicyError("intérprete inexistente: %s" % raw)
        if real not in self.interpreters:
            raise PolicyError("intérprete no autorizado: %s (agregalo a allowed_interpreters)" % real)
        if not os.access(real, os.X_OK):
            raise PolicyError("el intérprete no es ejecutable: %s" % real)
        return real

    def plan_command(self, cmdline, must_exist=True):
        """Devuelve (argv_o_string, usar_shell). Sin shell salvo allow_shell_jobs=true."""
        if not isinstance(cmdline, str) or not cmdline.strip():
            raise PolicyError("comando vacío")
        if self.cfg.allow_shell_jobs:
            return cmdline, True
        if _SHELL_META.search(cmdline):
            raise PolicyError("el comando usa pipes, redirecciones o encadenados (| & ; < > ` $()) y no se "
                              "ejecuta con shell. Usá un script Python o habilitá allow_shell_jobs (inseguro)")
        try:
            argv = shlex.split(cmdline)
        except ValueError as e:
            raise PolicyError("comando inválido: %s" % e)
        if not argv:
            raise PolicyError("comando vacío")
        exe = argv[0]
        if os.sep in exe:
            real = _real(os.path.expanduser(exe))
            if real in self.commands:
                if not os.access(real, os.X_OK):
                    raise PolicyError("el comando no es ejecutable: %s" % real)
                argv[0] = real
            else:
                argv[0] = self.resolve(exe, must_exist=must_exist, kind="file", need="x")
        else:
            found = shutil.which(exe, path=SAFE_PATH)
            real = _real(found) if found else None
            if not real or real not in self.commands:
                raise PolicyError("el comando '%s' no está autorizado (agregalo a allowed_commands)" % exe)
            argv[0] = real
        return argv, False


# ---------------------------------------------------------------------- entorno y secretos
def safe_env(cfg, extra=None):
    """Entorno mínimo para hijos: sólo variables de la lista blanca."""
    allow = cfg.env_passthrough
    exact = {a for a in allow if not a.endswith("*")}
    prefixes = tuple(a[:-1] for a in allow if a.endswith("*"))
    env = {k: v for k, v in os.environ.items() if k in exact or (prefixes and k.startswith(prefixes))}
    env.setdefault("PATH", SAFE_PATH)
    if extra:
        env.update(extra)
    return env


def read_secret_file(path):
    """Lee un secreto de archivo; rechaza archivos legibles por 'otros'."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise PolicyError("%s no es un archivo regular" % path)
    if st.st_mode & 0o007:
        raise PolicyError("%s es legible por otros usuarios (usá chmod 0640/0600)" % path)
    with open(path, "r") as f:
        return f.read().strip()


def harden_db_files(db_path):
    for suffix in ("", "-wal", "-shm"):
        p = db_path + suffix
        if os.path.exists(p):
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
