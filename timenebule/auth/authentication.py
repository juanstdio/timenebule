# -*- coding: utf-8 -*-
"""Autenticación propia: proveedores desacoplados, sesiones en servidor, límite de intentos y usuarios."""
import hashlib
import re
import secrets
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field

from . import passwords
from .authorization import ROLES, role_permissions

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
SESSION_TOUCH_SECS = 30
MAX_SESSIONS_PER_USER = 10
TEMP_TTL = 7 * 86400


class AuthError(Exception):
    """Credenciales inválidas / sesión inválida."""


class RateLimited(Exception):
    def __init__(self, retry_after):
        Exception.__init__(self, "demasiados intentos")
        self.retry_after = max(1, int(retry_after))


class ValidationError(ValueError):
    pass


class ConflictError(ValidationError):
    pass


class NotFoundError(Exception):
    pass


@dataclass
class Actor:
    """Quién realiza una operación (para auditoría)."""
    username: str
    id: int = None
    ip: str = None


@dataclass
class Principal:
    id: int
    username: str
    role: str
    must_change: bool
    last_login: float
    session: str
    perms: frozenset = field(default_factory=frozenset)

    def can(self, perm):
        return perm in self.perms


@dataclass
class LoginResult:
    token: str
    principal: Principal


class AuthProvider(ABC):
    """Contrato de un proveedor de identidad. Devuelve la fila de usuario o None."""
    name = ""

    @abstractmethod
    def authenticate(self, username, password):
        raise NotImplementedError


class LocalProvider(AuthProvider):
    name = "local"

    def __init__(self, svc):
        self.svc = svc

    def authenticate(self, username, password):
        row = self.svc.q1("SELECT * FROM users WHERE username=?", (username,))
        if not row or not row["password_hash"] or row["auth_source"] != "local":
            passwords.verify_dummy(password)
            return None
        ok, rehash = passwords.verify_password(password, row["password_hash"])
        if not ok:
            return None
        if rehash:
            self.svc.ex("UPDATE users SET password_hash=? WHERE id=?", (passwords.hash_password(password), row["id"]))
        return row


class RateLimiter:
    """Ventana deslizante en memoria. Cuenta intentos por IP y por nombre de usuario *exista o no*
    (así no se puede enumerar usuarios por el comportamiento del bloqueo)."""

    def __init__(self, clock=time.time, user_max=5, user_window=900, ip_max=20, ip_window=600, ip_lock=300,
                 base_lock=30, cap_lock=900):
        self.clock, self.lock = clock, threading.Lock()
        self.user_max, self.user_window, self.ip_max, self.ip_window = user_max, user_window, ip_max, ip_window
        self.ip_lock, self.base_lock, self.cap_lock = ip_lock, base_lock, cap_lock
        self.fails, self.until = {}, {}

    def reset(self):
        with self.lock:
            self.fails.clear()
            self.until.clear()

    def check(self, ip, user):
        now, wait = self.clock(), 0
        with self.lock:
            for key in ("ip:" + (ip or "?"), "user:" + (user or "")):
                wait = max(wait, self.until.get(key, 0) - now)
        return wait if wait > 0 else 0

    def fail(self, ip, user):
        now = self.clock()
        with self.lock:
            if len(self.fails) > 20000:
                self.fails.clear()
                self.until.clear()
            for key, mx, window in (("ip:" + (ip or "?"), self.ip_max, self.ip_window),
                                    ("user:" + (user or ""), self.user_max, self.user_window)):
                dq = self.fails.setdefault(key, deque())
                dq.append(now)
                while dq and dq[0] < now - window:
                    dq.popleft()
                if len(dq) >= mx:
                    lock = (self.ip_lock if key.startswith("ip:")
                            else min(self.cap_lock, self.base_lock * 2 ** (len(dq) - mx)))
                    self.until[key] = now + lock

    def success(self, user):
        with self.lock:
            self.fails.pop("user:" + (user or ""), None)
            self.until.pop("user:" + (user or ""), None)


class AuthService:
    def __init__(self, q, q1, ex, audit, get_setting, set_setting, cfg_fn, clock=time.time):
        self.q, self.q1, self.ex, self.audit = q, q1, ex, audit
        self.get_setting, self.set_setting, self.cfg_fn, self.clock = get_setting, set_setting, cfg_fn, clock
        self.providers = [LocalProvider(self)]
        self.limiter = RateLimiter(clock=clock)

    def reset_runtime(self):
        self.limiter = RateLimiter(clock=self.clock)

    # ------------------------------------------------------------------ utilidades
    @staticmethod
    def _hash_token(token):
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _principal(self, row, session):
        return Principal(id=row["id"], username=row["username"], role=row["role"],
                         must_change=bool(row["must_change_password"]), last_login=row["last_login"],
                         session=session, perms=role_permissions(row["role"]))

    @staticmethod
    def _pub(row):
        return {"id": row["id"], "username": row["username"], "role": row["role"], "enabled": bool(row["enabled"]),
                "must_change_password": bool(row["must_change_password"]), "auth_source": row["auth_source"],
                "created": row["created"], "created_by": row.get("created_by"), "last_login": row["last_login"],
                "last_login_ip": row["last_login_ip"], "password_changed": row.get("password_changed"),
                "sessions": row.get("sessions", 0)}

    def _user(self, uid):
        row = self.q1("SELECT * FROM users WHERE id=?", (uid,))
        if not row:
            raise NotFoundError("Usuario inexistente")
        return row

    def _enabled_admins(self, excluding=None):
        return self.q1("SELECT COUNT(*) n FROM users WHERE role='administrator' AND enabled=1 AND id!=?",
                       (excluding or 0,))["n"]

    def _a(self, actor):
        return (actor.username, actor.id, actor.ip) if actor else (None, None, None)

    # ------------------------------------------------------------------ login / sesiones
    def login(self, username, password, ip="", user_agent=""):
        uname = username.strip().lower()[:64] if isinstance(username, str) else ""
        pw = password if isinstance(password, str) else ""
        wait = self.limiter.check(ip, uname)
        if wait:
            self.audit.log("auth.login", "blocked", actor=uname, ip=ip, detail="límite de intentos")
            raise RateLimited(wait)
        user = None
        for p in self.providers:
            user = p.authenticate(uname, pw)
            if user:
                break
        generic = AuthError("Usuario o contraseña incorrectos")
        if not user or not user["enabled"]:
            self.limiter.fail(ip, uname)
            self.audit.log("auth.login", "fail", actor=uname, ip=ip,
                           detail="cuenta deshabilitada" if user else "credenciales inválidas")
            raise generic
        now = self.clock()
        if user["must_change_password"] and user["password_expires"] and user["password_expires"] < now:
            self.audit.log("auth.login", "fail", actor=uname, actor_id=user["id"], ip=ip,
                           detail="credencial temporal vencida")
            raise AuthError("La credencial temporal venció. Pedí un reseteo desde la consola del servidor "
                            "(python3 -m timenebule reset-admin).")
        self.limiter.success(uname)
        token = secrets.token_urlsafe(32)
        cfg = self.cfg_fn()
        self.ex("INSERT INTO sessions(token_hash,user_id,created,last_seen,expires,ip,user_agent) VALUES(?,?,?,?,?,?,?)",
                (self._hash_token(token), user["id"], now, now, now + cfg.session_hours * 3600, ip,
                 (user_agent or "")[:200]))
        self.ex("DELETE FROM sessions WHERE user_id=? AND token_hash NOT IN "
                "(SELECT token_hash FROM sessions WHERE user_id=? ORDER BY created DESC LIMIT ?)",
                (user["id"], user["id"], MAX_SESSIONS_PER_USER))
        self.ex("UPDATE users SET last_login=?, last_login_ip=? WHERE id=?", (now, ip, user["id"]))
        self.audit.log("auth.login", "ok", actor=user["username"], actor_id=user["id"], ip=ip,
                       entity="user", entity_id=user["id"])
        row = dict(user, last_login=now)
        return LoginResult(token, self._principal(row, self._hash_token(token)))

    def authenticate_request(self, token):
        if not token or not isinstance(token, str) or len(token) > 200:
            return None
        h = self._hash_token(token)
        row = self.q1("SELECT s.last_seen, s.expires, u.id, u.username, u.role, u.enabled, u.must_change_password, "
                      "u.last_login FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", (h,))
        if not row:
            return None
        now, cfg = self.clock(), self.cfg_fn()
        if row["expires"] <= now or now - row["last_seen"] > cfg.session_idle_minutes * 60 or not row["enabled"]:
            self.ex("DELETE FROM sessions WHERE token_hash=?", (h,))
            return None
        if now - row["last_seen"] > SESSION_TOUCH_SECS:
            self.ex("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, h))
        return self._principal(row, h)

    def logout(self, principal, ip=None):
        self.ex("DELETE FROM sessions WHERE token_hash=?", (principal.session,))
        self.audit.log("auth.logout", "ok", actor=principal.username, actor_id=principal.id, ip=ip)

    def revoke_user_sessions(self, uid, keep=None):
        self.ex("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", (uid, keep or ""))

    def purge_sessions(self):
        now, idle = self.clock(), self.cfg_fn().session_idle_minutes * 60
        self.ex("DELETE FROM sessions WHERE expires<=? OR last_seen<?", (now, now - idle))

    # ------------------------------------------------------------------ contraseñas
    def _policy(self, password, username):
        try:
            passwords.validate_policy(password, username, self.cfg_fn().min_password_length)
        except ValueError as e:
            raise ValidationError(str(e))

    def change_password(self, principal, current, new, ip=None):
        row = self._user(principal.id)
        wait = self.limiter.check(ip, principal.username)
        if wait:
            raise RateLimited(wait)
        ok, _ = passwords.verify_password(current if isinstance(current, str) else "", row["password_hash"] or "")
        if not ok:
            self.limiter.fail(ip, principal.username)
            self.audit.log("auth.password_change", "fail", actor=principal.username, actor_id=principal.id, ip=ip,
                           detail="contraseña actual incorrecta")
            raise AuthError("La contraseña actual es incorrecta")
        if new == current:
            raise ValidationError("La nueva contraseña debe ser distinta de la actual")
        self._policy(new, principal.username)
        self.ex("UPDATE users SET password_hash=?, must_change_password=0, password_expires=NULL, password_changed=? "
                "WHERE id=?", (passwords.hash_password(new), self.clock(), principal.id))
        self.revoke_user_sessions(principal.id, keep=principal.session)   # invalida las demás sesiones
        self.audit.log("auth.password_change", "ok", actor=principal.username, actor_id=principal.id, ip=ip,
                       entity="user", entity_id=principal.id, after={"must_change_password": False})

    def set_password(self, actor, uid, new, must_change=True):
        row = self._user(uid)
        if row["auth_source"] != "local":
            raise ValidationError("La cuenta es externa: la contraseña no se administra acá")
        if actor and actor.id == uid:
            raise ValidationError("Para cambiar tu propia contraseña usá 'Mi contraseña'")
        self._policy(new, row["username"])
        self.ex("UPDATE users SET password_hash=?, must_change_password=?, password_expires=?, password_changed=? "
                "WHERE id=?", (passwords.hash_password(new), 1 if must_change else 0,
                               self.clock() + TEMP_TTL if must_change else None, self.clock(), uid))
        self.revoke_user_sessions(uid)
        a = self._a(actor)
        self.audit.log("user.password_reset", "ok", actor=a[0], actor_id=a[1], ip=a[2], entity="user", entity_id=uid,
                       after={"must_change_password": bool(must_change)})

    # ------------------------------------------------------------------ usuarios
    def create_user(self, actor, username, password, role, must_change=True, ttl=TEMP_TTL, audit_action="user.create"):
        uname = (username or "").strip().lower() if isinstance(username, str) else ""
        if not USERNAME_RE.match(uname):
            raise ValidationError("Usuario inválido: 3-32 caracteres (a-z, 0-9, punto, guion, guion bajo)")
        if role not in ROLES:
            raise ValidationError("Rol inválido")
        self._policy(password, uname)
        now, a = self.clock(), self._a(actor)
        try:
            uid = self.ex("INSERT INTO users(username,password_hash,role,enabled,must_change_password,password_expires,"
                          "auth_source,created,created_by,password_changed) VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (uname, passwords.hash_password(password), role, 1, 1 if must_change else 0,
                           now + ttl if must_change else None, "local", now, a[0], now))
        except sqlite3.IntegrityError:
            raise ConflictError("Ya existe un usuario con ese nombre")
        self.audit.log(audit_action, "ok", actor=a[0], actor_id=a[1], ip=a[2], entity="user", entity_id=uid,
                       after={"username": uname, "role": role, "must_change_password": bool(must_change)})
        return self._pub(self._user(uid))

    def list_users(self):
        rows = self.q("SELECT u.*, (SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id AND s.expires>?) AS sessions "
                      "FROM users u ORDER BY u.username", (self.clock(),))
        return [self._pub(r) for r in rows]

    def update_user(self, actor, uid, role=None, enabled=None):
        row = self._user(uid)
        a = self._a(actor)
        new_role = row["role"] if role is None else role
        new_en = row["enabled"] if enabled is None else (1 if enabled else 0)
        if new_role not in ROLES:
            raise ValidationError("Rol inválido")
        if row["auth_source"] != "local" and role is not None:
            raise ValidationError("El rol de cuentas externas se define por mapeo de grupos")
        loses_admin = row["role"] == "administrator" and row["enabled"] and (new_role != "administrator" or not new_en)
        if loses_admin and self._enabled_admins(excluding=uid) < 1:
            raise ConflictError("Debe quedar al menos un administrador habilitado")
        if actor and actor.id == uid and not new_en:
            raise ConflictError("No podés deshabilitar tu propia cuenta")
        if new_role != row["role"]:
            self.ex("UPDATE users SET role=? WHERE id=?", (new_role, uid))
            self.audit.log("user.role_change", "ok", actor=a[0], actor_id=a[1], ip=a[2], entity="user", entity_id=uid,
                           before={"role": row["role"]}, after={"role": new_role})
        if new_en != row["enabled"]:
            self.ex("UPDATE users SET enabled=? WHERE id=?", (new_en, uid))
            if not new_en:
                self.revoke_user_sessions(uid)
            self.audit.log("user.disable" if not new_en else "user.enable", "ok", actor=a[0], actor_id=a[1], ip=a[2],
                           entity="user", entity_id=uid, before={"enabled": bool(row["enabled"])},
                           after={"enabled": bool(new_en)})
        return self._pub(self._user(uid))

    def delete_user(self, actor, uid):
        row = self._user(uid)
        if actor and actor.id == uid:
            raise ConflictError("No podés eliminar tu propia cuenta")
        if row["role"] == "administrator" and row["enabled"] and self._enabled_admins(excluding=uid) < 1:
            raise ConflictError("Debe quedar al menos un administrador habilitado")
        self.ex("DELETE FROM users WHERE id=?", (uid,))
        a = self._a(actor)
        self.audit.log("user.delete", "ok", actor=a[0], actor_id=a[1], ip=a[2], entity="user", entity_id=uid,
                       before={"username": row["username"], "role": row["role"]})

    def activity(self, uid, limit=100):
        row = self._user(uid)
        return self.q("SELECT id,ts,actor,ip,action,entity,entity_id,result,detail FROM audit_log "
                      "WHERE actor_id=? OR (entity='user' AND entity_id=?) OR lower(actor)=lower(?) "
                      "ORDER BY id DESC LIMIT ?", (uid, str(uid), row["username"], max(1, min(500, limit))))

    # ------------------------------------------------------------------ onboarding
    def onboarding_required(self, principal):
        return principal.role == "administrator" and self.get_setting("onboarding_done") != "1"

    def complete_onboarding(self, principal, username, password, ip=None):
        if not self.onboarding_required(principal):
            raise ConflictError("El onboarding ya fue completado")
        user = self.create_user(Actor(principal.username, principal.id, ip), username, password, "reader",
                                must_change=True)
        self.set_setting("onboarding_done", "1")
        self.audit.log("onboarding.complete", "ok", actor=principal.username, actor_id=principal.id, ip=ip,
                       entity="user", entity_id=user["id"], after={"first_reader": user["username"]})
        return user
