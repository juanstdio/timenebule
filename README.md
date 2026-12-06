## TimeNebule

**TimeNebule** es un administrador de tareas programadas (*Job Scheduler*) desarrollado en Python, inspirado en herramientas de automatización y planificación como AutoSys y cron.

Permite centralizar la programación, ejecución, supervisión y administración de scripts Python y comandos Shell desde una interfaz web, sin necesidad de gestionar manualmente entradas en el crontab del sistema.

El proyecto está implementado en un único archivo Python (`server.py`), utiliza SQLite para la persistencia de datos y cuenta con una interfaz web integrada, sin dependencias de CDN ni necesidad de conexión a Internet para su funcionamiento habitual.

### Características principales

#### 1. Administración de tareas (Jobs)
- Alta, modificación y eliminación de tareas programadas.
- Ejecución manual bajo demanda.
- Habilitación y pausa individual de tareas.
- Soporte para scripts Python y comandos Shell.
- Configuración de argumentos, intérprete y directorio de trabajo.
- Control de ejecuciones simultáneas y prevención de solapamientos.

#### 2. Motor de planificación
Permite configurar diferentes modalidades de ejecución:
- **Intervalos:** ejecución cada determinada cantidad de segundos, minutos u horas.
- **Programación diaria:** ejecución en una o varias horas específicas, con selección de días de la semana.
- **Expresiones Cron:** compatibilidad con expresiones cron de cinco campos y macros habituales como `@daily`, `@hourly`, `@weekly` y `@monthly`.

El motor de planificación funciona de manera independiente mediante hilos de ejecución y calcula dinámicamente la próxima ejecución de cada tarea.

#### 3. Historial y seguimiento de ejecuciones
Cada ejecución genera un registro persistente que incluye:
- Fecha y hora de inicio y finalización.
- Duración total.
- Estado de ejecución y código de salida.
- PID del proceso.
- Comando ejecutado.
- Salidas estándar (`stdout`) y de error (`stderr`).
- Identificación del origen de ejecución (programada o manual).

Permite consultar el historial, filtrar por tarea o estado y visualizar los logs de cada ejecución. También permite detener procesos en curso.

#### 4. Monitoreo y telemetría del sistema
Incluye un módulo de monitoreo que recopila periódicamente información del servidor:
- Uso de CPU y carga del sistema (*Load Average*).
- Memoria RAM utilizada y disponible.
- Uso de Swap.
- Espacio utilizado y disponible en disco.
- Tráfico de red entrante y saliente.
- Cantidad de tareas en ejecución.
- Consumo de memoria del propio proceso TimeNebule.

La información se almacena históricamente en SQLite y se presenta mediante indicadores y gráficos temporales en la interfaz web.

El módulo utiliza `psutil` cuando está disponible, pero también dispone de mecanismos alternativos basados en `/proc` para obtener métricas en sistemas Linux.

#### 5. Notificaciones mediante Telegram
Integración opcional con Telegram para recibir:
- Notificaciones de finalización de tareas.
- Alertas de ejecuciones fallidas.
- Registros de `stdout` y `stderr`.
- Alertas cuando una tarea supera el tiempo de ejecución esperado.

Los mensajes se gestionan mediante una cola persistente en SQLite, con reintentos automáticos ante errores de conectividad y limitaciones de la API de Telegram.

#### 6. Control de tiempos de ejecución
Cada tarea puede tener configurados dos umbrales independientes:
- **Alert After:** genera una alerta cuando una ejecución supera el tiempo establecido.
- **Kill After:** finaliza automáticamente una ejecución que excede el tiempo máximo permitido.

También contempla límites globales de concurrencia y tamaño máximo de salida almacenada por proceso.

#### 7. Importación de crontab
Incluye un importador que permite:
- Leer el crontab actual del usuario mediante `crontab -l`.
- Analizar contenido de crontab pegado manualmente.
- Validar expresiones y comandos.
- Detectar posibles duplicados.
- Revisar las tareas antes de importarlas.
- Seleccionar individualmente qué entradas incorporar.

La importación no modifica el crontab original.

#### 8. Persistencia y mantenimiento
Utiliza SQLite en modo WAL (*Write-Ahead Logging*) para almacenar:
- Definiciones de tareas.
- Historial de ejecuciones.
- Métricas de telemetría.
- Configuración del sistema.
- Cola de notificaciones pendientes.

Incluye políticas configurables de retención histórica y mantenimiento periódico de la base de datos.

### Arquitectura

TimeNebule está desarrollado utilizando exclusivamente la biblioteca estándar de Python, con `psutil` como dependencia opcional.

| Componente | Tecnología |
|---|---|
| Backend | Python 3 |
| Servidor HTTP | `http.server` |
| API | HTTP / JSON |
| Interfaz web | HTML, CSS y JavaScript |
| Persistencia | SQLite |
| Concurrencia | `threading` |
| Ejecución de procesos | `subprocess` |
| Notificaciones | Telegram Bot API |
| Telemetría | `/proc` y `psutil` opcional |

### Seguridad

- Autenticación HTTP Basic configurable mediante parámetros de inicio.
- Validación de solicitudes de modificación mediante cabeceras específicas.
- Validación de origen de las solicitudes.
- Restricción de acceso por defecto a localhost cuando no se configura autenticación.
- Protección frente a salidas excesivamente grandes de los procesos.

**Importante:** al habilitar el acceso desde interfaces de red externas a localhost, se recomienda configurar autenticación mediante `--auth` y utilizar HTTPS a través de un proxy inverso.

### Objetivo del proyecto

Proporcionar una alternativa liviana y autónoma para la automatización de tareas en servidores Linux, combinando planificación, ejecución, registro histórico, notificaciones y monitoreo de infraestructura en una única herramienta, con una interfaz centralizada y sin depender de plataformas externas de gestión.
