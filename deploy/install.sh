#!/usr/bin/env bash
# Instalación/actualización idempotente de TimeNebule. Ejecutar como root: sudo ./deploy/install.sh [--start]
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_USER=timenebule
APP_DIR=/opt/timenebule
STATE_DIR=/var/lib/timenebule
CONF_DIR=/etc/timenebule
START=0
[[ "${1:-}" == "--start" ]] && START=1

[[ $EUID -eq 0 ]] || { echo "Ejecutá este instalador como root (sólo para instalar; el servicio NO corre como root)." >&2; exit 1; }
command -v python3 >/dev/null || { echo "Falta python3" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || { echo "Se requiere Python >= 3.8" >&2; exit 1; }

# 1) Usuario y grupo de sistema dedicados (sin login, sin sudo, sin grupos extra)
if ! getent group "$APP_USER" >/dev/null; then groupadd --system "$APP_USER"; fi
if ! id -u "$APP_USER" >/dev/null 2>&1; then
  useradd --system --gid "$APP_USER" --home-dir "$STATE_DIR" --no-create-home \
          --shell /usr/sbin/nologin --comment "TimeNebule service" "$APP_USER"
fi

# 2) Código: propiedad de root, sólo lectura para el servicio (no puede modificar su propio código)
install -d -m 0755 -o root -g root "$APP_DIR"
rm -rf "$APP_DIR/timenebule"
cp -a "$SRC/timenebule" "$APP_DIR/timenebule"
cp -a "$SRC/README.md" "$APP_DIR/" 2>/dev/null || true
find "$APP_DIR" -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root "$APP_DIR"
chmod -R go-w "$APP_DIR"

# 3) Datos y configuración
install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$STATE_DIR"
install -d -m 0750 -o "$APP_USER" -g "$APP_USER" "$STATE_DIR/scripts"
install -d -m 0750 -o root -g "$APP_USER" "$CONF_DIR"
if [[ ! -f "$CONF_DIR/timenebule.conf" ]]; then
  install -m 0640 -o root -g "$APP_USER" "$SRC/deploy/timenebule.conf.example" "$CONF_DIR/timenebule.conf"
  echo "Config creada: $CONF_DIR/timenebule.conf"
else
  echo "Config existente conservada: $CONF_DIR/timenebule.conf"
fi

# 3b) Bootstrap del administrador. Se ejecuta ACÁ (fuera del sandbox de systemd) porque los MTA como Postfix usan
#     binarios setgid (postdrop) que NoNewPrivileges=true bloquea dentro de la unit.
BOOT_RC=0
runuser -u "$APP_USER" -- env PYTHONPATH="$APP_DIR" TIMENEBULE_CONF="$CONF_DIR/timenebule.conf" \
    python3 -m timenebule bootstrap || BOOT_RC=$?
if [[ $BOOT_RC -eq 3 ]]; then
  echo "AVISO: no se pudo enviar el correo local a root. Obtené la credencial desde una terminal:"
  echo "  sudo -u $APP_USER env PYTHONPATH=$APP_DIR TIMENEBULE_CONF=$CONF_DIR/timenebule.conf python3 -m timenebule reset-admin"
elif [[ $BOOT_RC -ne 0 ]]; then
  echo "ERROR en el bootstrap (código $BOOT_RC)" >&2; exit $BOOT_RC
fi

# 4) Migración de la base heredada (PySched) si existe junto al código viejo
for f in pysched.db pysched.db-wal pysched.db-shm; do
  if [[ -f "$SRC/$f" && ! -f "$STATE_DIR/timenebule.db" ]]; then
    echo "Base heredada encontrada ($SRC/$f): copiala manualmente a $STATE_DIR/ y renombrala a timenebule.db*"
    break
  fi
done

# 5) systemd
install -m 0644 "$SRC/deploy/timenebule.service" /etc/systemd/system/timenebule.service
systemctl daemon-reload
systemctl enable timenebule.service
if [[ $START -eq 1 ]]; then
  systemctl restart timenebule.service
  systemctl --no-pager --full status timenebule.service || true
else
  echo "Instalado. Revisá $CONF_DIR/timenebule.conf y luego: systemctl start timenebule"
fi
