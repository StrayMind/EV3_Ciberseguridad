"""!
@file app.py
@brief "Sistema Alumnos" de SecureDev: API y portal web de alumnos (Evaluación Parcial 3, OCY1102).

Además de las rutas de negocio, la app publica métricas para Prometheus en /metrics.
Las métricas de seguridad (logins fallidos y peticiones sospechosas) se ven en Grafana.
"""
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque

from flask import Flask, Response, g, jsonify, render_template_string, request
from markupsafe import escape
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from werkzeug.security import check_password_hash

app = Flask(__name__)

## Clave de la aplicación y credenciales del administrador.
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
ADMIN_USUARIO = "admin"
## Hash PBKDF2-SHA256 (con sal y 600.000 iteraciones) de la clave del administrador.
ADMIN_CLAVE_HASH = "pbkdf2:sha256:600000$RkYvV53icUcgSUF7$9c74de96c29e93a7ef9edef99fd759ccd9486b0feca0afcfde6468673b80531a"
app.config["SECRET_KEY"] = SECRET_KEY

## Protección contra fuerza bruta: máximo de fallos por ventana de tiempo (por IP y por usuario).
MAX_INTENTOS = 5
VENTANA_SEGUNDOS = 900
_fallos = defaultdict(deque)
_candado = threading.Lock()

## Versión desplegada: la inyecta el pipeline (1.0.<build>+<commit>). Sirve para la trazabilidad.
VERSION = os.environ.get("APP_VERSION", "dev")
## Archivo SQLite con los alumnos (cada entorno usa el suyo).
DB_PATH = os.environ.get("DB_PATH", "alumnos.db")

ALUMNOS_INICIALES = [
    (1, "Ana Pérez", "Ingeniería en Informática", 6.1),
    (2, "Benjamín Rojas", "Ingeniería en Ciberseguridad", 5.4),
    (3, "Camila Soto", "Analista Programador", 6.8),
    (4, "Diego Muñoz", "Ingeniería en Informática", 4.9),
]

# ---------------------------------------------------------------- métricas (no modificar los nombres)
HTTP_PETICIONES = Counter("http_requests_total", "Peticiones HTTP atendidas", ["method", "endpoint", "status"])
HTTP_LATENCIA = Histogram("http_request_duration_seconds", "Duración de las peticiones HTTP", ["endpoint"])
LOGIN_FALLIDOS = Counter("login_fallidos_total", "Intentos de inicio de sesión fallidos")
LOGIN_BLOQUEADOS = Counter("login_bloqueados_total", "Intentos de login rechazados por exceso de fallos")
LOGIN_EXITOSOS = Counter("login_exitosos_total", "Inicios de sesión correctos")
SOSPECHOSAS = Counter("peticiones_sospechosas_total", "Peticiones con patrones de ataque", ["tipo"])
APP_INFO = Gauge("app_info", "Versión desplegada de la aplicación", ["version"])
APP_INFO.labels(version=VERSION).set(1)

## Patrones que delatan un intento de ataque (detección, no bloqueo).
PATRONES_ATAQUE = {
    "xss": re.compile(r"<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*img", re.I),
    "sqli": re.compile(r"('|%27)\s*(or|and|union)\b|union\s+select|--|;\s*drop\b|sleep\(", re.I),
    "path_traversal": re.compile(r"\.\./|\.\.\\|%2e%2e", re.I),
}

PORTADA = """<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><title>Sistema Alumnos</title></head>
<body>
<h1>Sistema Alumnos · SecureDev</h1>
<p>Versión {{ version }}</p>
<ul>
  <li><a href="/alumnos">Listado de alumnos (JSON)</a></li>
  <li><a href="/alumnos/1">Alumno 1</a></li>
  <li><a href="/hello?name=Ana">Saludo</a></li>
</ul>
<h2>Buscar alumno</h2>
<form action="/alumnos/buscar" method="get">
  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
  <input name="nombre" value="Ana"> <button type="submit">Buscar</button>
</form>
<h2>Acceso administrador</h2>
<form action="/login" method="post">
  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
  <input name="usuario" value="admin"> <input name="clave" type="password" value="">
  <button type="submit">Entrar</button>
</form>
</body>
</html>"""


def _segundos_bloqueo(*claves):
    """!
    @brief Calcula cuántos segundos faltan para que se libere el bloqueo de alguna clave.
    @param claves Claves a revisar (por ejemplo «ip:1.2.3.4» y «user:admin»).
    @return Segundos de espera restantes; 0 si ninguna clave está bloqueada.
    """
    ahora = time.monotonic()
    espera = 0
    with _candado:
        for clave in claves:
            cola = _fallos[clave]
            while cola and ahora - cola[0] > VENTANA_SEGUNDOS:
                cola.popleft()
            if len(cola) >= MAX_INTENTOS:
                espera = max(espera, int(VENTANA_SEGUNDOS - (ahora - cola[0])) + 1)
    return espera


def _registrar_fallo(*claves):
    """!
    @brief Anota un intento de login fallido para cada clave.
    @param claves Claves a las que se suma el fallo.
    """
    ahora = time.monotonic()
    with _candado:
        for clave in claves:
            _fallos[clave].append(ahora)


def _limpiar_fallos(*claves):
    """!
    @brief Borra el historial de fallos tras un login correcto.
    @param claves Claves a limpiar.
    """
    with _candado:
        for clave in claves:
            _fallos.pop(clave, None)


def conectar():
    """!
    @brief Abre (una vez por petición) la conexión a la base de datos SQLite.
    @return Conexión sqlite3 con filas accesibles por nombre de columna.
    """
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def cerrar_db(_error):
    """!
    @brief Cierra la conexión a la base de datos al terminar cada petición.
    @param _error Excepción de la petición (si la hubo); no se usa.
    """
    db = g.pop("db", None)
    if db is not None:
        db.close()


def iniciar_db():
    """!
    @brief Crea la tabla de alumnos y carga los datos iniciales si está vacía.
    """
    db = sqlite3.connect(DB_PATH)
    db.execute("CREATE TABLE IF NOT EXISTS alumnos (id INTEGER PRIMARY KEY, nombre TEXT, carrera TEXT, promedio REAL)")
    if db.execute("SELECT COUNT(*) FROM alumnos").fetchone()[0] == 0:
        db.executemany("INSERT INTO alumnos VALUES (?, ?, ?, ?)", ALUMNOS_INICIALES)
    db.commit()
    db.close()


@app.before_request
def antes_de_la_peticion():
    """!
    @brief Marca el inicio de la petición y cuenta los parámetros con patrones de ataque.
    """
    g.inicio = time.perf_counter()
    # Token CSRF (double-submit cookie): el mismo valor viaja en una cookie y en el formulario.
    g.csrf_token = request.cookies.get("csrf_token") or secrets.token_urlsafe(32)
    valores = list(request.args.values()) + list(request.form.values())
    for tipo, patron in PATRONES_ATAQUE.items():
        if any(patron.search(v) for v in valores):
            SOSPECHOSAS.labels(tipo=tipo).inc()
            app.logger.warning("Petición sospechosa (%s) desde %s a %s", tipo, request.remote_addr, request.path)


@app.after_request
def despues_de_la_peticion(respuesta):
    """!
    @brief Registra la métrica de cada petición atendida.
    @param respuesta Respuesta que Flask enviará al cliente.
    @return La misma respuesta.
    """
    respuesta.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'"
    respuesta.headers["X-Content-Type-Options"] = "nosniff"
    respuesta.headers["X-Frame-Options"] = "DENY"
    respuesta.headers["Referrer-Policy"] = "no-referrer"
    if "csrf_token" in g and request.cookies.get("csrf_token") != g.csrf_token:
        respuesta.set_cookie("csrf_token", g.csrf_token, httponly=True, samesite="Strict")
    endpoint = request.url_rule.rule if request.url_rule else "desconocido"
    if endpoint != "/metrics":
        HTTP_PETICIONES.labels(request.method, endpoint, str(respuesta.status_code)).inc()
        HTTP_LATENCIA.labels(endpoint).observe(time.perf_counter() - g.get("inicio", time.perf_counter()))
    return respuesta


@app.route("/")
def portada():
    """!
    @brief Portada HTML con enlaces y formularios del sistema.
    @return Página HTML.
    """
    return render_template_string(PORTADA, version=VERSION, csrf_token=g.csrf_token)


@app.route("/hello")
def hello():
    """!
    @brief Saluda al usuario cuyo nombre llega en el parámetro de URL «name».
    @return Página HTML con el saludo.
    """
    name = request.args.get("name", "visitante")[:50]
    # escape() convierte < > & " ' en entidades HTML: el navegador lo muestra como texto, no lo ejecuta.
    return f"<h1>Hola, {escape(name)}!</h1>"


@app.route("/health")
def health():
    """!
    @brief Estado de la aplicación (lo usan el despliegue y el monitoreo).
    @return JSON {"estado": "ok"}.
    """
    return jsonify({"estado": "ok"})


@app.route("/version")
def version():
    """!
    @brief Versión desplegada, para la trazabilidad.
    @return JSON con el nombre y la versión de la aplicación.
    """
    return jsonify({"aplicacion": "Sistema Alumnos", "version": VERSION})


@app.route("/alumnos")
def listar_alumnos():
    """!
    @brief Lista todos los alumnos.
    @return JSON con la lista de alumnos.
    """
    filas = conectar().execute("SELECT * FROM alumnos ORDER BY id").fetchall()
    return jsonify([dict(f) for f in filas])


@app.route("/alumnos/<int:alumno_id>")
def obtener_alumno(alumno_id):
    """!
    @brief Obtiene un alumno por su identificador.
    @param alumno_id Identificador numérico del alumno.
    @return JSON con el alumno, o error 404 si no existe.
    """
    fila = conectar().execute("SELECT * FROM alumnos WHERE id = ?", (alumno_id,)).fetchone()
    if fila is None:
        return jsonify({"error": "Alumno no encontrado"}), 404
    return jsonify(dict(fila))


@app.route("/alumnos/buscar")
def buscar_alumnos():
    """!
    @brief Busca alumnos cuyo nombre contenga el texto del parámetro «nombre».
    @return JSON con los alumnos encontrados.
    """
    nombre = request.args.get("nombre", "")[:50]
    # Consulta parametrizada: el valor viaja separado del SQL y nunca se interpreta como código.
    # Los comodines propios de LIKE (% _) se escapan para que el usuario no los use como patrón.
    patron = "%" + nombre.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    try:
        filas = conectar().execute(
            "SELECT * FROM alumnos WHERE nombre LIKE ? ESCAPE '\\' ORDER BY id", (patron,)
        ).fetchall()
    except sqlite3.Error:
        app.logger.exception("Error al buscar alumnos")
        return jsonify({"error": "Error interno"}), 500  # sin detalles internos ni la consulta
    return jsonify([dict(f) for f in filas])


@app.route("/login", methods=["POST"])
def login():
    """!
    @brief Valida las credenciales del administrador enviadas por formulario.
    @return JSON con el resultado; 401 si las credenciales no son válidas.
    """
    token_form = request.form.get("csrf_token", "")
    token_cookie = request.cookies.get("csrf_token", "")
    if not token_cookie or not secrets.compare_digest(token_form.encode(), token_cookie.encode()):
        return jsonify({"error": "Token CSRF inválido"}), 403

    usuario = request.form.get("usuario", "")[:64]
    clave = request.form.get("clave", "")[:128]
    claves = (f"ip:{request.remote_addr}", f"user:{usuario.lower()}")

    espera = _segundos_bloqueo(*claves)
    if espera:
        LOGIN_BLOQUEADOS.inc()
        app.logger.warning("Login bloqueado por fuerza bruta (usuario '%s') desde %s", usuario, request.remote_addr)
        respuesta = jsonify({"error": "Demasiados intentos. Intente más tarde."})
        respuesta.status_code = 429
        respuesta.headers["Retry-After"] = str(espera)
        return respuesta

    if usuario == ADMIN_USUARIO and check_password_hash(ADMIN_CLAVE_HASH, clave):
        _limpiar_fallos(*claves)
        LOGIN_EXITOSOS.inc()
        return jsonify({"mensaje": "Bienvenido, administrador"})

    _registrar_fallo(*claves)
    LOGIN_FALLIDOS.inc()
    app.logger.warning("Login fallido para el usuario '%s' desde %s", usuario, request.remote_addr)
    return jsonify({"error": "Credenciales inválidas"}), 401


@app.route("/metrics")
def metrics():
    """!
    @brief Métricas en formato Prometheus.
    @return Texto con las métricas.
    """
    return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)


iniciar_db()

if __name__ == "__main__":
    app.run(host=os.environ.get("APP_HOST", "127.0.0.1"), port=5000, debug=False)
