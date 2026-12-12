"""Arnés del laboratorio DVWA: crea la base (setup.php) y fija el nivel de seguridad en low.

Lo corre `salvoconducto lab up dvwa` una vez, al crear el laboratorio, en un contenedor
efímero de la red salvo-lab. No es tráfico de auditoría: no pasa por la compuerta ni
queda en ninguna bitácora de encargo.

Contrato (igual para todos los `preparar.py`): la URL del frente llega en SALVO_LAB_URL;
el script imprime en stdout un JSON {VARIABLE: valor} con las cuentas de prueba (o {})
y todo lo demás va a stderr. Solo stdlib.
"""

import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ['SALVO_LAB_URL'].rstrip('/')
NIVEL = 'low'
# Usuarios que trae DVWA de fábrica (públicos y ficticios, documentados en su README).
CUENTAS = {'ADMIN': ('admin', 'password'), 'GORDONB': ('gordonb', 'abc123')}

_jar = http.cookiejar.CookieJar()
_web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(_jar))


def _log(msg: str) -> None:
    print(f'[preparar dvwa] {msg}', file=sys.stderr)


def _pedir(ruta: str, datos: dict | None = None) -> str:
    cuerpo = urllib.parse.urlencode(datos).encode() if datos is not None else None
    with _web.open(f'{BASE}/{ruta}', data=cuerpo, timeout=20) as r:
        return r.read().decode('utf-8', 'replace')


def _token(html: str) -> str:
    m = re.search(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)['\"]", html)
    if not m:
        raise RuntimeError('no encontré el user_token (anti-CSRF) en la página')
    return m.group(1)


def _esperar(segundos: int = 180) -> None:
    fin = time.monotonic() + segundos
    while True:
        try:
            _pedir('setup.php')
            return
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            if time.monotonic() > fin:
                raise RuntimeError(f'DVWA no respondió en {segundos} s: {e}') from e
            time.sleep(2)


def main() -> None:
    _esperar()
    html = _pedir('setup.php')
    html = _pedir('setup.php', {'create_db': 'Create / Reset Database', 'user_token': _token(html)})
    if 'Setup successful' not in html and 'has been created' not in html:
        raise RuntimeError('setup.php no confirmó la creación de la base')
    _log('base creada')

    usuario, clave = CUENTAS['ADMIN']
    html = _pedir('login.php')
    datos = {'username': usuario, 'password': clave, 'Login': 'Login'}
    html = _pedir('login.php', datos | {'user_token': _token(html)})
    if 'logout.php' not in html:
        raise RuntimeError('no pude iniciar sesión con la cuenta de fábrica')

    html = _pedir('security.php')
    datos = {'security': NIVEL, 'seclev_submit': 'Submit'}
    html = _pedir('security.php', datos | {'user_token': _token(html)})
    if not re.search(rf'Security Level.{{0,80}}{NIVEL}', html, re.IGNORECASE | re.DOTALL):
        raise RuntimeError(f'no pude fijar el nivel de seguridad en {NIVEL}')
    _log(f'nivel de seguridad: {NIVEL}')

    salida = {}
    for rol, (u, c) in CUENTAS.items():
        salida[f'SALVO_LAB_DVWA_{rol}_USUARIO'] = u
        salida[f'SALVO_LAB_DVWA_{rol}_CLAVE'] = c
    print(json.dumps(salida))


if __name__ == '__main__':
    try:
        main()
    except Exception as e:  # el arnés reporta y sale con error; lab.py lo muestra
        _log(f'falló: {e}')
        sys.exit(1)
