# TimeNebule

Scheduler y control plane liviano (ex PySched). Solo biblioteca estándar de Python ≥ 3.8 (`psutil` opcional).

```bash
python3 -m timenebule --config /etc/timenebule/timenebule.conf   # producción (usuario dedicado)
python3 -m timenebule                                             # desarrollo: todo junto al código
python3 -m unittest discover -s tests -v                          # tests
```

> **Estado: Fases 1 (seguridad del SO) y 2 (autenticación, RBAC, usuarios) completadas.** Pendiente: Fase 3 (auditoría
> completa) en adelante. Por defecto solo escucha en `127.0.0.1`.

## Instalación (Linux + systemd)

```bash
sudo ./deploy/install.sh            # crea usuario/grupo 'timenebule', instala en /opt/timenebule, unit y config
sudoedit /etc/timenebule/timenebule.conf
sudo systemctl start timenebule && journalctl -u timenebule -f
```

| Qué | Dónde | Dueño / modo |
|---|---|---|
| Código | `/opt/timenebule` | `root`, solo lectura para el servicio |
| Configuración | `/etc/timenebule` | `root:timenebule` 0750 (conf 0640) |
| Datos + SQLite | `/var/lib/timenebule` | `timenebule` 0700 (DB 0600) |
| Scripts de jobs | `/var/lib/timenebule/scripts` | `timenebule` 0750 |
| Logs | journald | — |

El servicio **se niega a arrancar como root** (sin flag de excepción).

## Autenticación y usuarios (Fase 2)

**Primer arranque (bootstrap).** Si no hay administrador, se crea `admin` con una credencial temporal aleatoria
(`secrets`, 24 caracteres) que se envía por **correo local a root** (`sendmail`/`mail`). Solo se guarda su hash
(scrypt); nunca aparece en logs, consola ni auditoría (verificado por tests). Vence en 7 días y se invalida al fijar la
definitiva. Es idempotente: la marca `bootstrap_done` impide regenerarla, aunque después se borre el admin.

> `install.sh` ejecuta el bootstrap **fuera** del sandbox de systemd: Postfix usa `postdrop` (setgid) y
> `NoNewPrivileges=true` lo bloquearía dentro de la unit. Que el MTA *acepte* el mensaje no garantiza que llegue al buzón.

**Sin correo configurado**, desde una terminal interactiva:

```bash
sudo -u timenebule env PYTHONPATH=/opt/timenebule TIMENEBULE_CONF=/etc/timenebule/timenebule.conf \
     python3 -m timenebule reset-admin          # muestra la clave UNA vez (rechaza si no hay TTY); --mail la envía a root
```

Rehabilita la cuenta, restaura el rol Administrator, cierra sus sesiones y queda auditado como `console:<usuario del SO>`.

**Flujo.** Login con la temporal → cambio obligatorio de contraseña → **onboarding obligatorio** (crear el primer usuario
Reader) → dashboard. Mientras falte un paso, el backend responde 403 (`password_change_required` /
`onboarding_required`) a todo lo demás; no es solo la UI.

| Rol | Permisos |
|---|---|
| Reader | consultar jobs, estados, historial y resultados |
| Operator | Reader + ejecutar jobs a demanda |
| Editor | Operator + crear y modificar jobs (incluye importar crontab) |
| Administrator | todo: eliminar jobs, detener ejecuciones, usuarios y roles, configuración, auditoría |

* **Denegado por defecto:** una única tabla de rutas→permiso (`ROUTES` en `server.py`); lo que no figura da 404.
* **Contraseñas:** `scrypt` (`hashlib`), sal por hash, parámetros dentro del hash (rehash automático al endurecerlos),
  política de ≥12 caracteres, sin el nombre de usuario, sin contraseñas comunes.
* **Sesiones** en servidor (SQLite), token de 256 bits (solo se guarda su SHA-256), cookie `HttpOnly; SameSite=Strict`
  (+`Secure` con `secure_cookies=true`), expiración por inactividad (30 min) y absoluta (12 h), rotación en cada login,
  invalidación al cerrar sesión, deshabilitar al usuario o cambiar su contraseña. El rol se lee en cada request.
* **Fuerza bruta:** 5 fallos → bloqueo creciente por usuario (30 s … 15 min), 20 por IP → 5 min. Cuenta usuarios que no
  existen igual que los que sí (sin enumeración) y el tiempo de respuesta se iguala con un hash ficticio.
* **CSRF:** SameSite=Strict + cabecera `X-Requested-With` obligatoria + validación de `Origin` y de `Host`.
* **Usuarios:** alta, rol, deshabilitar, resetear clave, eliminar, último acceso y actividad. Protecciones: siempre queda un
  administrador habilitado y nadie puede deshabilitarse/eliminarse a sí mismo.
* **LDAP (solo preparación):** `auth/ldap.py` define el contrato (`AuthProvider`, `LdapConfig`) y el mapeo grupo→rol; la
  autorización solo mira el rol, así que sumar LDAP no toca el RBAC. `LdapProvider.authenticate` lanza `NotImplementedError`.
* **Migraciones:** `schema_version`, cada migración en una transacción, backup automático previo (`timenebule.db.bak-vN-…`,
  se conservan 5), reversibles salvo la baseline. `python3 -m timenebule migrate [--to N --yes]`.
* **Auditoría (base):** tabla `audit_log` append-only (triggers que bloquean UPDATE/DELETE) con redacción de secretos.
  La Fase 2 registra login/logout, contraseñas, usuarios, roles, bootstrap, onboarding y accesos denegados.

Detrás de un proxy HTTPS configurá `[auth] secure_cookies = true` y, solo si el proxy es de confianza, `trust_proxy = true`.

## Modelo de seguridad de ejecución

* **Directorios autorizados** (`allowed_dirs`): solo se ejecutan scripts cuya ruta *real* (tras resolver symlinks)
  esté dentro. Se rechaza `..`, byte nulo, archivos que no existen/no son regulares/sin permiso de lectura, y scripts
  (o su directorio, salvo sticky) escribibles por cualquier usuario. `symlinks = deny` prohíbe cualquier enlace.
* **Doble validación**: al crear/editar el job *y* de nuevo justo antes de cada ejecución (con la ruta canónica),
  así un cambio posterior (symlink, política nueva) también se bloquea. Aplica igual a jobs de importación crontab.
* **Intérpretes** autorizados (`allowed_interpreters`) y **comandos** autorizados (`allowed_commands`).
* **Sin shell**: los jobs tipo "comando" se ejecutan con `argv` directo. Pipes/redirecciones/`;`/`&&`/`` ` ``/`$()`
  se rechazan. `allow_shell_jobs = true` los habilita **sin validar rutas** (inseguro, opt-in).
* **Entorno de los jobs** por lista blanca (`env_passthrough`): no heredan `*_AUTH`, tokens ni `PYTHONPATH`.
* **Secretos**: `telegram_token_file` (0640) evita guardar el token en SQLite. DB y WAL con modo 0600.
* **systemd** (`deploy/timenebule.service`): `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectSystem=strict`,
  `ProtectHome`, `ReadWritePaths` mínimo, sin capabilities, filtros de namespaces/SUID, límites de memoria/tareas,
  reinicio automático con límite de reintentos.

**Alcance:** la política controla *qué se lanza*. Lo que un job puede *tocar* lo limitan los permisos Unix del usuario
`timenebule` y el sandbox de systemd (`ReadWritePaths`). Queda una ventana TOCTOU residual entre validar y `exec`;
se mitiga porque se ejecuta la ruta canónica y el usuario del servicio no debería poder escribir fuera de sus directorios.

### Tareas privilegiadas
`NoNewPrivileges=true` impide que `sudo` eleve privilegios en jobs **locales**. Opciones (ver `deploy/sudoers.example`):
(A) correrlas como job remoto SSH en el nodo destino con una regla sudoers limitada (Fase 4); (B) drop-in opt-in con
`NoNewPrivileges=false`, documentado y con reglas mínimas.

### Scripts fuera de `/var/lib/timenebule`
`ProtectHome=true` oculta `/home`. Poné los scripts en un directorio como `/opt/jobs`, agregalo a `allowed_dirs` y a
`ReadOnlyPaths=` (o `ReadWritePaths=` si deben escribir) en la unit.

## Cambios que rompen compatibilidad (respecto a PySched 1.0)

| Cambio | Impacto | Qué hacer |
|---|---|---|
| Rutas fuera de `allowed_dirs` bloqueadas | Jobs existentes con rutas absolutas arbitrarias fallan con estado `error` y mensaje claro | Agregar el directorio a `allowed_dirs` o mover los scripts |
| Jobs "shell" con pipes/redirecciones | Rechazados al crear y al ejecutar | Pasarlos a un script Python, usar `allowed_commands`, o `allow_shell_jobs=true` (inseguro) |
| `cwd` por defecto de jobs importados | Antes `~`; ahora el directorio del script | Definir `cwd` explícito si hace falta |
| DB `pysched.db` → `timenebule.db` | Se renombra sola al arrancar si el nuevo no existe | — (en instalación nueva copiar la DB a `/var/lib/timenebule/`) |
| Variables `PYSCHED_*` → `TIMENEBULE_*` | `PYSCHED_*` siguen funcionando como alias | Migrar cuando convenga |
| **HTTP Basic / `--auth` eliminado** | `--auth` y `PYSCHED_AUTH` se ignoran con un aviso; no son un acceso alternativo | Entrar con los usuarios nuevos |
| **Todo requiere login** | Scripts externos que llamaban a la API sin sesión reciben 401 | (tokens de API de solo lectura: no implementados) |
| Esquema de DB v1 → v2 | Se migra solo al arrancar, con backup previo | Si hay que volver atrás: `migrate --to 1 --yes` (borra usuarios y auditoría) |
| Primer arranque tras actualizar | Se crea `admin` y se envía la clave a root | Revisar `mail` de root o usar `reset-admin` |
| Entorno de jobs filtrado | Jobs que dependían de variables heredadas dejan de verlas | Agregarlas a `env_passthrough` |
| `crontab -l` como usuario dedicado | Devuelve vacío | Pegar el contenido del crontab del usuario original |

## Actualización, backup y recuperación

* **Actualizar:** `git pull && sudo ./deploy/install.sh --start` (conserva `/etc/timenebule/timenebule.conf` y los datos).
* **Backup consistente** (mientras corre): `sudo -u timenebule sqlite3 /var/lib/timenebule/timenebule.db ".backup '/ruta/backup.db'"`.
  Respaldar también `/etc/timenebule`. No copiar el `.db` en caliente sin `.backup` (modo WAL).
* **Recuperar:** `systemctl stop timenebule`, restaurar `timenebule.db` (dueño `timenebule`, modo 0600), `systemctl start timenebule`.
  Las ejecuciones que estaban en curso al caer quedan marcadas `orphaned`.

## Limitaciones conocidas / pendiente

* `systemd-analyze verify` pasa sin avisos, pero la unit **no se probó arrancando systemd real** (el entorno de
  desarrollo no lo tiene): validala en un host de prueba antes de producción. Si algún job legítimo falla por el sandbox,
  ajustá `ReadWritePaths`/`ReadOnlyPaths` antes de relajar otras directivas.
* **Auditoría parcial:** aún no se auditan altas/cambios/borrado de jobs, ejecuciones manuales, cambios de programación
  ni de configuración, y no hay pantalla de consulta (Fase 3).
* **Contraseñas con scrypt, no Argon2id:** Argon2id no existe en la biblioteca estándar. El prefijo `scrypt$` del hash permite
  sumarlo después sin migrar datos.
* El límite de intentos vive en memoria: se reinicia al reiniciar el servicio.
* No hay MFA ni tokens de API; un administrador bloqueado por fuerza bruta se recupera esperando o con `reset-admin`.
* Sin TLS propio: usar proxy inverso HTTPS para cualquier acceso que no sea `127.0.0.1`.
* La unit de systemd y `install.sh` (incluido el bootstrap por correo) no se probaron con systemd/MTA reales.
* El token de Telegram sin `telegram_token_file` sigue en SQLite en texto plano (protegido por permisos 0600).
