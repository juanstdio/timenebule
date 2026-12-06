# -*- coding: utf-8 -*-
"""Preparación para LDAP / Active Directory (NO implementado todavía).

Lo que existe ahora es sólo el contrato: la configuración esperada y el mapeo grupo -> rol, que es lógica pura.
Un futuro LdapProvider devolverá una identidad con `role` ya resuelto y el resto del sistema (sesiones, RBAC,
auditoría) no cambia, porque la autorización sólo mira el rol.
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .authentication import AuthProvider
from .authorization import ROLES


@dataclass
class LdapConfig:
    server_uri: str = ""                 # ldaps://ldap.ejemplo.com:636
    base_dn: str = ""
    bind_dn: str = ""
    bind_password_file: str = ""         # el secreto NO va en el archivo de configuración
    start_tls: bool = False
    ca_file: str = ""                    # validación de certificado obligatoria (no se permite desactivar)
    user_filter: str = "(sAMAccountName={username})"
    group_attribute: str = "memberOf"
    group_role_map: Dict[str, str] = field(default_factory=dict)   # {"cn=tn-admins,ou=...": "administrator"}


def map_groups_to_role(groups: List[str], mapping: Dict[str, str]) -> Optional[str]:
    """Devuelve el rol de mayor privilegio entre los grupos del usuario, o None si ninguno aplica."""
    norm = {k.strip().lower(): v for k, v in mapping.items()}
    best = -1
    for g in groups or []:
        role = norm.get(str(g).strip().lower())
        if role in ROLES:
            best = max(best, ROLES.index(role))
    return ROLES[best] if best >= 0 else None


class LdapProvider(AuthProvider):
    name = "ldap"

    def __init__(self, config: LdapConfig):
        self.config = config

    def authenticate(self, username, password):
        raise NotImplementedError("La autenticación LDAP no está implementada en esta etapa")
