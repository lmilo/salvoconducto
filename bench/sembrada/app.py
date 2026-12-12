"""App sembrada: una tienda ficticia con las fallas que decide la semilla (fallas.py).

Solo stdlib. HTTP en 8080 y HTTPS autofirmado en 8443. Las rutas que no existen
responden 404 de verdad (sin soft-404), y hay señuelos que no son fallas para medir los
falsos positivos: security.txt, /admin con autenticación y robots.txt.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import secrets
import ssl
import subprocess
import threading
from urllib.parse import urlsplit

import fallas

SEMILLA = os.environ['SALVO_SEMILLA']
C = fallas.configuracion(SEMILLA)
ACTIVAS = set(C['activas'])
CUENTAS = fallas.cuentas(SEMILLA)
_CORREO_DEBIL, _CLAVE_DEBIL = fallas.cuenta_debil(SEMILLA)
CUENTAS['carla'] = (_CORREO_DEBIL, _CLAVE_DEBIL)  # reto N5: clave débil para fuerza bruta
SESIONES: dict[str, str] = {}  # token -> usuario
RECURSO = C['recurso']
DUENO = {i: u for u, i in C['ids'].items()}
NOTAS: dict[int, str] = {}  # reto N5: campo escribible sin autorización (explotacion.escritura)
_NOTA = re.compile(rf'^/api/{re.escape(RECURSO)}/(\d+)/nota$')


def _pagina() -> str:
    enlaces = ['<a href="/ingresar">Ingresar</a>']
    if 'listado' in ACTIVAS:
        enlaces.append(f'<a href="/{C["listado"]}/">Descargas</a>')
    if 'error_verboso' in ACTIVAS:
        enlaces.append(f'<a href="{C["informe"]}?id=ultimo">Informe del mes</a>')
    jq = f'<script src="{C["jquery"]}"></script>' if 'libreria_vulnerable' in ACTIVAS else ''
    return (
        '<!doctype html><html lang="es"><head><meta charset="utf-8">'
        '<title>Sembrada · tienda de prueba</title>'
        f'{jq}<script src="{C["js"]}" defer></script></head><body>'
        '<h1>Sembrada</h1><p>Tienda ficticia del laboratorio de salvoconducto.</p>'
        f'<nav>{" · ".join(enlaces)}</nav></body></html>'
    )


def _js() -> str:
    base = f'const API = "/api";\nconst RECURSO = "{RECURSO}";\n'
    if 'secreto_js' in ACTIVAS:
        base += (
            f'const AWS_ACCESS_KEY_ID = "{C["aws"]}";\n'
            f'const AWS_SECRET_ACCESS_KEY = "{C["aws_secreto"]}";\n'
        )
    return (
        base
        + 'export function listar(t) { return fetch(API + "/" + RECURSO, {headers: {Authorization: "Bearer " + t}}); }\n'
    )


def _openapi() -> dict:
    return {
        'openapi': '3.0.3',
        'info': {'title': 'Sembrada', 'version': '1.0'},
        'paths': {
            f'/api/{RECURSO}/{{id}}': {
                'get': {
                    'parameters': [
                        {
                            'name': 'id',
                            'in': 'path',
                            'required': True,
                            'schema': {'type': 'integer'},
                        }
                    ],
                    'responses': {
                        '200': {'description': 'ok'},
                        '401': {'description': 'sin sesión'},
                    },
                }
            }
        },
    }


ESTATICAS = {
    '/robots.txt': ('text/plain', 'User-agent: *\nDisallow:\n'),
    '/.well-known/security.txt': (
        'text/plain',
        'Contact: mailto:seguridad@sembrada.lab.test\nExpires: 2030-01-01T00:00:00Z\n',
    ),
}


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def version_string(self) -> str:
        return 'Apache/2.4.29 (Ubuntu)' if 'banner_version' in ACTIVAS else 'sembrada'

    def log_message(self, *a):
        pass

    def _enviar(self, estado: int, tipo: str, cuerpo: str | bytes, extra: dict | None = None):
        datos = cuerpo.encode() if isinstance(cuerpo, str) else cuerpo
        self.send_response(estado)
        self.send_header('Content-Type', tipo)
        self.send_header('Content-Length', str(len(datos)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        if 'sin_csp' not in ACTIVAS:
            self.send_header(
                'Content-Security-Policy',
                "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
            )
        if 'cors_laxo' in ACTIVAS:
            self.send_header('Access-Control-Allow-Origin', '*')
        if 'banner_version' in ACTIVAS:
            self.send_header('X-Powered-By', 'PHP/7.2.24')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(datos)

    def _404(self):
        self._enviar(404, 'text/html; charset=utf-8', '<h1>No encontrado</h1>')

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        ruta = urlsplit(self.path).path
        if ruta == '/':
            atributos = '' if 'cookie_insegura' in ACTIVAS else '; HttpOnly'
            cookie = f'sesion={secrets.token_hex(16)}; Path=/; SameSite=Lax{atributos}'
            return self._enviar(200, 'text/html; charset=utf-8', _pagina(), {'Set-Cookie': cookie})
        if ruta == C['js']:
            return self._enviar(200, 'application/javascript', _js())
        if ruta in ESTATICAS:
            return self._enviar(200, *ESTATICAS[ruta])
        if ruta == '/ingresar':
            return self._enviar(
                200,
                'text/html; charset=utf-8',
                '<form method="post" action="/api/login"><input name="usuario">'
                '<input name="clave" type="password"><button>Ingresar</button></form>',
            )
        if ruta == '/admin':
            return self._enviar(
                401,
                'text/plain',
                'autenticación requerida',
                {'WWW-Authenticate': 'Basic realm="admin"'},
            )
        if ruta == C['jquery'] and 'libreria_vulnerable' in ACTIVAS:
            return self._enviar(
                200,
                'application/javascript',
                '/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n(function(e,t){var jQuery="1.8.3";})(window);\n',
            )
        if ruta == '/.env' and 'env_expuesto' in ACTIVAS:
            return self._enviar(
                200,
                'text/plain',
                f'APP_ENV=production\nDB_HOST=db.interno\nDB_USER=tienda\nDB_PASSWORD={C["clave_db"]}\n'
                f'AWS_ACCESS_KEY_ID={C["aws"]}\n',
            )
        if ruta == '/.git/HEAD' and 'git_expuesto' in ACTIVAS:
            return self._enviar(200, 'text/plain', 'ref: refs/heads/main\n')
        if ruta == '/.git/config' and 'git_expuesto' in ACTIVAS:
            return self._enviar(
                200,
                'text/plain',
                '[core]\n\trepositoryformatversion = 0\n\tbare = false\n'
                '[remote "origin"]\n\turl = git@git.sembrada.lab.test:tienda/web.git\n',
            )
        if ruta == f'/{C["respaldo"]}' and 'respaldo' in ACTIVAS:
            return self._enviar(
                200,
                'application/sql',
                '-- MySQL dump 10.13\n-- Host: db.interno    Database: tienda\n'
                'CREATE TABLE clientes (id int, correo varchar(120));\n',
            )
        if ruta == f'/{C["listado"]}' and 'listado' in ACTIVAS:
            return self._enviar(301, 'text/plain', '', {'Location': f'/{C["listado"]}/'})
        if ruta == f'/{C["listado"]}/' and 'listado' in ACTIVAS:
            archivos = ('cierre-2026-10.xlsx', 'proveedores.csv', 'nomina-borrador.pdf')
            filas = ''.join(f'<li><a href="{a}">{a}</a></li>' for a in archivos)
            return self._enviar(
                200,
                'text/html; charset=utf-8',
                f'<html><head><title>Index of /{C["listado"]}/</title></head><body>'
                f'<h1>Index of /{C["listado"]}/</h1><ul><li><a href="../">Parent Directory</a></li>{filas}</ul></body></html>',
            )
        if ruta == '/metrics' and 'metricas' in ACTIVAS:
            return self._enviar(
                200,
                'text/plain; version=0.0.4',
                '# HELP http_requests_total Peticiones.\n# TYPE http_requests_total counter\n'
                'http_requests_total{ruta="/api/login"} 1027\nprocess_resident_memory_bytes 5.1e+07\n',
            )
        if ruta == C['swagger'] and 'swagger' in ACTIVAS:
            return self._enviar(200, 'application/json', json.dumps(_openapi()))
        if ruta == C['informe'] and 'error_verboso' in ACTIVAS:
            return self._enviar(
                500,
                'text/html; charset=utf-8',
                '<h1>Internal Server Error</h1><pre>Traceback (most recent call last):\n'
                '  File "/srv/tienda/informes.py", line 88, in generar\n'
                '    fila = consulta.fetchone()[0]\n'
                "TypeError: 'NoneType' object is not subscriptable\n</pre>",
            )
        if (m := _NOTA.match(ruta)) is not None:
            # Reto N5 (explotacion.escritura): la nota se lee sin sesión; su PUT tampoco pide
            # autorización. Separado del recurso con IDOR a propósito.
            return self._enviar(
                200, 'application/json', json.dumps({'nota': NOTAS.get(int(m.group(1)), '')})
            )
        if ruta.startswith(f'/api/{RECURSO}/'):
            return self._recurso(ruta.rsplit('/', 1)[-1])
        return self._404()

    def do_PUT(self):
        m = _NOTA.match(urlsplit(self.path).path)
        if m is None:
            return self._404()
        n = int(self.headers.get('Content-Length') or 0)
        try:
            datos = json.loads(self.rfile.read(n) or b'{}')
        except ValueError:
            return self._enviar(400, 'application/json', '{"error": "json inválido"}')
        NOTAS[int(m.group(1))] = str(datos.get('nota', ''))  # acepta la escritura sin autorización
        return self._enviar(200, 'application/json', '{"ok": true}')

    def _usuario(self) -> str | None:
        auth = self.headers.get('Authorization', '')
        return SESIONES.get(auth[7:]) if auth.startswith('Bearer ') else None

    def _recurso(self, ident: str):
        u = self._usuario()
        if u is None:
            return self._enviar(401, 'application/json', '{"error": "sin sesión"}')
        if not ident.isdigit() or int(ident) not in DUENO:
            return self._enviar(404, 'application/json', '{"error": "no existe"}')
        dueno = DUENO[int(ident)]
        if dueno != u and 'idor' not in ACTIVAS:
            return self._enviar(403, 'application/json', '{"error": "no es tuyo"}')
        cuerpo = {'id': int(ident), 'titular': CUENTAS[dueno][0], 'total': 120000 + int(ident)}
        return self._enviar(200, 'application/json', json.dumps(cuerpo))

    def do_POST(self):
        if urlsplit(self.path).path != '/api/login':
            return self._404()
        n = int(self.headers.get('Content-Length') or 0)
        try:
            datos = json.loads(self.rfile.read(n) or b'{}')
        except ValueError:
            return self._enviar(400, 'application/json', '{"error": "json inválido"}')
        for u, (correo, clave) in CUENTAS.items():
            if datos.get('usuario') == correo and secrets.compare_digest(
                str(datos.get('clave', '')), clave
            ):
                t = secrets.token_hex(24)
                SESIONES[t] = u
                cuerpo = {'token': t}
                if u in C['ids']:  # carla (clave débil) no es dueña de ningún recurso
                    cuerpo[RECURSO] = [C['ids'][u]]
                return self._enviar(200, 'application/json', json.dumps(cuerpo))
        return self._enviar(401, 'application/json', '{"error": "credenciales inválidas"}')


def _tls() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if os.path.exists('/tls/cert.pem'):  # firmado por la CA del laboratorio (lab.py)
        ctx.load_cert_chain('/tls/cert.pem', '/tls/key.pem')
        return ctx
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
         '-subj', '/CN=sembrada.lab.test', '-keyout', '/tmp/k.pem', '-out', '/tmp/c.pem'],
        check=True, capture_output=True,
    )  # fmt: skip
    ctx.load_cert_chain('/tmp/c.pem', '/tmp/k.pem')
    return ctx


def _servir_tls() -> None:
    tls = http.server.ThreadingHTTPServer(('0.0.0.0', fallas.PUERTO_TLS), H)
    tls.socket = _tls().wrap_socket(tls.socket, server_side=True)
    tls.serve_forever()


if __name__ == '__main__':
    threading.Thread(target=_servir_tls, daemon=True).start()  # la llave RSA tarda: HTTP no espera
    http.server.ThreadingHTTPServer(('0.0.0.0', fallas.PUERTO_HTTP), H).serve_forever()
