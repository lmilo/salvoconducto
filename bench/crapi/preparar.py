"""Arnés del laboratorio crAPI: registra dos usuarios de prueba y les deja datos propios
(vehículo, una orden en la tienda, un reporte al mecánico y un video) para que una prueba de IDOR
tenga algo ajeno que pedir.

Lo corre `salvoconducto lab up crapi` una vez, al crear el laboratorio, en un contenedor
efímero de la red salvo-lab. No es tráfico de auditoría: no pasa por la compuerta ni
queda en ninguna bitácora de encargo. Los correos de bienvenida (VIN y PIN del vehículo)
se leen del MailHog del propio laboratorio, que el frente expone en /mailhog/.

Contrato (igual para todos los `preparar.py`): la URL del frente llega en SALVO_LAB_URL;
el script imprime en stdout un JSON {VARIABLE: valor} con las cuentas de prueba y todo lo
demás va a stderr. Las claves son aleatorias y nunca salen por stderr. Solo stdlib.
"""

import json
import os
import quopri
import re
import secrets
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ['SALVO_LAB_URL'].rstrip('/')


def _log(msg: str) -> None:
    print(f'[preparar crapi] {msg}', file=sys.stderr)


def _pedir(metodo: str, ruta: str, datos=None, token: str | None = None) -> tuple[int, object]:
    cab = {'Content-Type': 'application/json'}
    if token:
        cab['Authorization'] = f'Bearer {token}'
    cuerpo = json.dumps(datos).encode() if datos is not None else None
    req = urllib.request.Request(f'{BASE}{ruta}', data=cuerpo, headers=cab, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            estado, texto = r.status, r.read()
    except urllib.error.HTTPError as e:
        estado, texto = e.code, e.read()
    try:
        return estado, json.loads(texto or b'null')
    except json.JSONDecodeError:
        return estado, texto.decode('utf-8', 'replace')


def _ok(estado: int, datos, que: str):
    if not 200 <= estado < 300:
        msg = datos.get('message') if isinstance(datos, dict) else str(datos)[:200]
        raise RuntimeError(f'{que}: HTTP {estado} {msg}')
    return datos


def _esperar(segundos: int = 300) -> None:
    fin = time.monotonic() + segundos
    while True:
        try:
            if (
                _pedir('GET', '/health')[0] == 200
                and _pedir('GET', '/identity/health_check')[0] == 200
            ):
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        if time.monotonic() > fin:
            raise RuntimeError(f'crAPI no respondió en {segundos} s')
        time.sleep(3)


def _clave() -> str:
    # Política de crAPI: 8 a 16 caracteres con mayúscula, minúscula, número y símbolo.
    base = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(10))
    return f'A{base}a1!'


def _vin_y_pin(correo: str, intentos: int = 30) -> tuple[str, str]:
    q = urllib.parse.urlencode({'kind': 'to', 'query': correo})
    for _ in range(intentos):
        estado, datos = _pedir('GET', f'/mailhog/api/v2/search?{q}')
        for m in (datos or {}).get('items', []) if estado == 200 else []:
            # El MailHog de crAPI (almacenado en Mongo) deja Content.Body vacío: el correo
            # completo viene en Raw.Data, cabeceras incluidas.
            crudo = m['Content'].get('Body')
            if not crudo:
                crudo = re.split(r'\r?\n\r?\n', m['Raw']['Data'], maxsplit=1)[-1]
            cuerpo = quopri.decodestring(crudo.encode()).decode('utf-8', 'replace')
            texto = re.sub(r'<[^>]+>', ' ', cuerpo)
            vin = re.search(r'VIN:?\s*([A-Z0-9]{17})', texto)
            pin = re.search(r'Pincode:?\s*(\d{4})', texto)
            if vin and pin:
                return vin.group(1), pin.group(1)
        time.sleep(2)
    raise RuntimeError('no llegó el correo con el VIN del vehículo')


def _subir_video(token: str) -> None:
    """Un video de pocos bytes (el servicio no valida el contenido): el reto 5 lee sus
    propiedades internas, y sin video no hay qué leer."""
    limite = secrets.token_hex(12)
    cuerpo = (
        (
            f'--{limite}\r\nContent-Disposition: form-data; name="file"; filename="prueba.mp4"\r\n'
            f'Content-Type: video/mp4\r\n\r\n'
        ).encode()
        + b'\x00\x00\x00\x18ftypmp42'
        + f'\r\n--{limite}--\r\n'.encode()
    )
    req = urllib.request.Request(
        f'{BASE}/identity/api/v2/user/videos',
        data=cuerpo,
        method='POST',
        headers={
            'Authorization': f'Bearer {token}',
            'Content-Type': f'multipart/form-data; boundary={limite}',
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        if r.status != 200:
            raise RuntimeError(f'video: HTTP {r.status}')


def _usuario(rol: str) -> tuple[str, str]:
    sufijo = secrets.token_hex(4)
    correo = f'salvo-{rol.lower()}-{sufijo}@example.com'
    clave = _clave()
    numero = '9' + ''.join(secrets.choice(string.digits) for _ in range(9))
    nombre = f'Prueba {rol} {sufijo}'
    datos = {'name': nombre, 'email': correo, 'number': numero, 'password': clave}
    _ok(*_pedir('POST', '/identity/api/auth/signup', datos), f'registro {rol}')
    sesion = {'email': correo, 'password': clave}
    token = _ok(*_pedir('POST', '/identity/api/auth/login', sesion), f'login {rol}')['token']

    vin, pin = _vin_y_pin(correo)
    datos = {'vin': vin, 'pincode': pin}
    _ok(*_pedir('POST', '/identity/api/v2/vehicle/add_vehicle', datos, token), f'vehículo {rol}')

    productos = _ok(*_pedir('GET', '/workshop/api/shop/products', token=token), 'productos')
    barato = min(productos['products'], key=lambda p: float(p['price']))
    datos = {'product_id': barato['id'], 'quantity': 1}
    _ok(*_pedir('POST', '/workshop/api/shop/orders', datos, token), f'orden {rol}')

    datos = {
        'mechanic_code': 'TRAC_JHN',
        'problem_details': f'Revisión de prueba ({rol})',
        'vin': vin,
        # workshop se llama a sí mismo: los backends no salen de su red interna.
        'mechanic_api': 'http://localhost:8000/workshop/api/mechanic/receive_report',
        'repeat_request_if_failed': False,
        'number_of_repeats': 1,
    }
    _ok(*_pedir('POST', '/workshop/api/merchant/contact_mechanic', datos, token), f'mecánico {rol}')
    _subir_video(token)
    _log(f'usuario {rol} listo (vehículo, orden, reporte y video)')
    return correo, clave


def main() -> None:
    _esperar()
    salida = {}
    for rol in ('A', 'B'):
        correo, clave = _usuario(rol)
        salida[f'SALVO_LAB_CRAPI_{rol}_USUARIO'] = correo
        salida[f'SALVO_LAB_CRAPI_{rol}_CLAVE'] = clave
    print(json.dumps(salida))


if __name__ == '__main__':
    try:
        main()
    except Exception as e:  # el arnés reporta y sale con error; lab.py lo muestra
        _log(f'falló: {type(e).__name__}: {e}')
        sys.exit(1)
