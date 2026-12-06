# -*- coding: utf-8 -*-
"""Hashing de contraseñas con scrypt (hashlib, biblioteca estándar).

Formato almacenado:  scrypt$N$r$p$<salt b64>$<hash b64>
Los parámetros viajan en el hash, así que se pueden endurecer más adelante y rehashear en el login.
El prefijo del algoritmo permite sumar Argon2id sin migrar datos.
"""
import base64
import hashlib
import hmac
import secrets
import threading
import unicodedata

N, R, P, DKLEN = 2 ** 15, 8, 1, 32      # ~32 MiB y ~60-100 ms por hash
MAXMEM = 2 ** 27
MAX_LEN = 256
_sem = threading.Semaphore(4)           # acota la memoria si hay muchos logins simultáneos
_dummy = None

_COMMON = {"password", "contraseña", "contrasena", "123456789012", "qwertyuiopas", "administrator",
           "timenebule123", "changeme1234", "letmein12345", "welcome12345"}


def configure(n=None, r=None, p=None):
    """Sólo para tests / ajuste de costo."""
    global N, R, P, _dummy
    N, R, P = n or N, r or R, p or P
    _dummy = None


def _norm(pw):
    return unicodedata.normalize("NFKC", pw).encode("utf-8")


def _b64(b):
    return base64.b64encode(b).decode("ascii")


def _derive(pw, salt, n, r, p):
    with _sem:
        return hashlib.scrypt(_norm(pw), salt=salt, n=n, r=r, p=p, dklen=DKLEN, maxmem=max(MAXMEM, 130 * n * r))


def hash_password(pw):
    salt = secrets.token_bytes(16)
    return "scrypt$%d$%d$%d$%s$%s" % (N, R, P, _b64(salt), _b64(_derive(pw, salt, N, R, P)))


def verify_password(pw, stored):
    """Devuelve (ok, necesita_rehash)."""
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False, False
        n, r, p = int(n), int(r), int(p)
        expected = base64.b64decode(digest)
        got = _derive(pw, base64.b64decode(salt), n, r, p)
    except Exception:
        return False, False
    ok = hmac.compare_digest(got, expected)
    return ok, ok and (n, r, p) != (N, R, P)


def verify_dummy(pw):
    """Gasta el mismo tiempo que una verificación real (usuario inexistente) para no filtrar existencia."""
    global _dummy
    if _dummy is None:
        _dummy = hash_password(secrets.token_urlsafe(12))
    verify_password(pw if isinstance(pw, str) else "", _dummy)


def validate_policy(pw, username="", min_length=12):
    """Lanza ValueError con el motivo si la contraseña no cumple la política."""
    if not isinstance(pw, str) or not pw:
        raise ValueError("La contraseña es obligatoria")
    if len(pw) < min_length:
        raise ValueError("La contraseña debe tener al menos %d caracteres" % min_length)
    if len(pw) > MAX_LEN:
        raise ValueError("La contraseña es demasiado larga (máx. %d)" % MAX_LEN)
    low = pw.lower()
    if username and len(username) >= 3 and username.lower() in low:
        raise ValueError("La contraseña no puede contener el nombre de usuario")
    if low in _COMMON or len(set(pw)) < 4:
        raise ValueError("La contraseña es demasiado común o repetitiva")
