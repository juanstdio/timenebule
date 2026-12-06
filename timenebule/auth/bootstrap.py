# -*- coding: utf-8 -*-
"""Bootstrap del administrador y recuperación por consola.

* Primera ejecución: crea 'admin' con una credencial temporal aleatoria y la envía por correo local a root.
* La credencial NUNCA se escribe en logs ni en la base (sólo su hash) y se invalida al fijar la definitiva.
* Idempotente: la marca `bootstrap_done` impide regenerar credenciales (aunque luego se borre el admin).
* Si el correo local no funciona: `python3 -m timenebule reset-admin` (consola interactiva).
"""
import getpass
import os
import secrets
import shutil
import socket
import subprocess
import time
from email.message import EmailMessage

from .authentication import Actor, ConflictError

MAIL_PATH = "/usr/sbin:/usr/lib:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
BOOTSTRAP_TTL = 7 * 86400
CONSOLE_TTL = 86400


def temp_password():
    return secrets.token_urlsafe(18)


def _redact(text, secret):
    return (text or "").replace(secret, "***")[:200] if secret else (text or "")[:200]


def find_mailer(cfg):
    """(tipo, ruta) del MTA local: sendmail (o compatible) o mail/mailx."""
    if cfg.sendmail_path:
        return ("sendmail", cfg.sendmail_path) if os.access(cfg.sendmail_path, os.X_OK) else None
    for kind in ("sendmail", "mail", "mailx"):
        p = shutil.which(kind, path=MAIL_PATH)
        if p:
            return ("sendmail" if kind == "sendmail" else "mail", p)
    return None


def send_root_mail(cfg, subject, body, to="root", secret=""):
    """Entrega el mensaje al MTA local. Devuelve (ok, detalle). ok=True significa 'aceptado por el MTA local',
    no garantiza que llegue al buzón de root."""
    mailer = find_mailer(cfg)
    if not mailer:
        return False, "no se encontró sendmail ni mail en el sistema"
    kind, path = mailer
    try:
        if kind == "sendmail":
            msg = EmailMessage()
            msg["To"], msg["From"], msg["Subject"] = to, "timenebule@%s" % socket.gethostname(), subject
            msg.set_content(body)
            p = subprocess.run([path, "-t", "-i"], input=msg.as_bytes(), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=30)
        else:
            p = subprocess.run([path, "-s", subject, to], input=body.encode("utf-8"), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return False, "%s: %s" % (type(e).__name__, _redact(str(e), secret))
    if p.returncode != 0:
        return False, "el MTA devolvió %d: %s" % (p.returncode, _redact(p.stderr.decode("utf-8", "replace"), secret))
    return True, "aceptado por %s" % path


def _mail_body(username, password, ttl, reason):
    exp = time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() + ttl))
    return ("%s\n\nServidor: %s\nUsuario: %s\nContraseña temporal: %s\nVence: %s\n\n"
            "Iniciá sesión y se te pedirá fijar una contraseña definitiva. Después de cambiarla, esta credencial "
            "deja de ser válida. Borrá este correo.\n" % (reason, socket.gethostname(), username, password, exp))


def ensure_admin(svc, cfg, get_setting, set_setting, sender=send_root_mail):
    """Devuelve {'status': 'exists'|'created_mailed'|'created_mail_failed', 'detail': str}. Nunca la contraseña."""
    if get_setting("bootstrap_done") == "1":
        return {"status": "exists", "detail": "bootstrap ya realizado"}
    if svc.q1("SELECT 1 x FROM users WHERE role='administrator' LIMIT 1"):
        set_setting("bootstrap_done", "1")
        return {"status": "exists", "detail": "ya hay un administrador"}
    pw = temp_password()
    try:
        svc.create_user(Actor("bootstrap"), cfg.bootstrap_user, pw, "administrator", must_change=True,
                        ttl=BOOTSTRAP_TTL, audit_action="bootstrap.admin_created")
    except ConflictError:
        # otro proceso (p. ej. el instalador) lo creó justo antes
        set_setting("bootstrap_done", "1")
        return {"status": "exists", "detail": "creado por otro proceso"}
    set_setting("bootstrap_done", "1")
    ok, detail = sender(cfg, "[TimeNebule] Credencial temporal del administrador en %s" % socket.gethostname(),
                        _mail_body(cfg.bootstrap_user, pw, BOOTSTRAP_TTL, "Se creó la cuenta de administrador de TimeNebule."),
                        secret=pw)
    svc.audit.log("bootstrap.mail", "ok" if ok else "fail", actor="bootstrap", detail=detail)
    return {"status": "created_mailed" if ok else "created_mail_failed", "detail": detail}


def reset_admin(svc, cfg, username=None, mail=False, sender=send_root_mail):
    """Recuperación desde consola (requiere acceso al SO como el usuario del servicio).
    Devuelve {'password': str|None, 'mailed': bool, 'detail': str}; el llamador decide cómo mostrar la clave."""
    uname = (username or cfg.bootstrap_user).strip().lower()
    pw, who = temp_password(), "console:%s" % getpass.getuser()
    row = svc.q1("SELECT id FROM users WHERE username=?", (uname,))
    if row:
        svc.ex("UPDATE users SET password_hash=?, role='administrator', enabled=1, must_change_password=1, "
               "password_expires=?, password_changed=?, auth_source='local' WHERE id=?",
               (_hash(pw), svc.clock() + CONSOLE_TTL, svc.clock(), row["id"]))
        svc.revoke_user_sessions(row["id"])
        svc.audit.log("bootstrap.console_reset", "ok", actor=who, entity="user", entity_id=row["id"])
    else:
        svc.create_user(Actor(who), uname, pw, "administrator", must_change=True, ttl=CONSOLE_TTL,
                        audit_action="bootstrap.console_reset")
    svc.set_setting("bootstrap_done", "1")
    if mail:
        ok, detail = sender(cfg, "[TimeNebule] Nueva credencial temporal de %s" % uname,
                            _mail_body(uname, pw, CONSOLE_TTL, "Se reseteó el acceso desde la consola del servidor."),
                            secret=pw)
        return {"password": None if ok else pw, "mailed": ok, "detail": detail}
    return {"password": pw, "mailed": False, "detail": "mostrar en consola interactiva"}


def _hash(pw):
    from . import passwords
    return passwords.hash_password(pw)
