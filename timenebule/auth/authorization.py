# -*- coding: utf-8 -*-
"""RBAC: cuatro roles y sus permisos. Independiente del origen de la identidad (local / LDAP futuro)."""

ROLES = ("reader", "operator", "editor", "administrator")
ROLE_LABELS = {"reader": "Reader", "operator": "Operator", "editor": "Editor", "administrator": "Administrator"}

_READER = {"system.read", "jobs.read", "runs.read"}
_OPERATOR = _READER | {"jobs.run"}
_EDITOR = _OPERATOR | {"jobs.create", "jobs.update"}
_ADMIN = _EDITOR | {"jobs.delete", "runs.kill", "settings.read", "settings.update", "users.manage", "audit.read"}

ROLE_PERMISSIONS = {
    "reader": frozenset(_READER),
    "operator": frozenset(_OPERATOR),
    "editor": frozenset(_EDITOR),
    "administrator": frozenset(_ADMIN),
}
ALL_PERMISSIONS = frozenset(_ADMIN)


def role_permissions(role):
    return ROLE_PERMISSIONS.get(role, frozenset())


def has_permission(role, perm):
    return perm in role_permissions(role)
