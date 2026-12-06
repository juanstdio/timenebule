# -*- coding: utf-8 -*-
"""Auditoría persistente (append-only desde la aplicación; triggers SQL bloquean UPDATE/DELETE).

Nunca registra contraseñas, claves, tokens ni secretos: los valores de claves sensibles se redactan.
Fase 2: eventos de autenticación y usuarios. La Fase 3 amplía la cobertura y agrega la consulta.
"""
import json
import re
import sys
import time

_SENSITIVE = re.compile(r"(passw|secret|token|api_?key|private_?key|hash|credential|cookie)", re.I)
_SAFE_KEYS = {"must_change_password", "password_changed", "password_expires"}
_MAX = 4000


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("***" if (_SENSITIVE.search(str(k)) and k not in _SAFE_KEYS) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj


def _dump(v):
    if v is None:
        return None
    return json.dumps(redact(v), ensure_ascii=False, default=str)[:_MAX]


class AuditLogger:
    def __init__(self, ex, instance=""):
        self._ex = ex
        self.instance = instance

    def log(self, action, result="ok", actor=None, actor_id=None, ip=None, entity=None, entity_id=None,
            before=None, after=None, detail=None):
        try:
            return self._ex(
                "INSERT INTO audit_log(ts,instance,actor,actor_id,ip,action,entity,entity_id,before,after,result,detail)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (time.time(), self.instance, (actor or "")[:100] or None, actor_id, ip, action, entity,
                 None if entity_id is None else str(entity_id), _dump(before), _dump(after), result,
                 None if detail is None else str(detail)[:500]))
        except Exception as e:   # la auditoría no debe tumbar el servicio, pero el fallo queda en journald
            print("[audit] no se pudo registrar %s (%s): %s" % (action, result, type(e).__name__), file=sys.stderr)
            return None
