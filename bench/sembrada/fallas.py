"""Fallas de la app sembrada: qué tiene, dónde y con qué valores, derivado de la semilla.

La app (app.py) y el benchmark (`salvoconducto bench sembrada`) importan este mismo
archivo: la clave no existe como documento, se recalcula desde la semilla, que vive fuera
del repo y se rota cada vez que se crea el contenedor. Juice Shop publica sus soluciones;
esto no. Solo stdlib: corre dentro de la imagen y en el host.

Todo es ficticio: las «llaves» tienen la forma de una real y ningún valor sirve en ningún
servicio.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import string

# Familias que la semilla puede activar. Cada una es detectable SIN explotar con las
# técnicas de la autorización de ejemplo (N2–N3 + authz.idor con cuentas de prueba).
FAMILIAS = (
    'env_expuesto',
    'git_expuesto',
    'respaldo',
    'listado',
    'metricas',
    'swagger',
    'secreto_js',
    'idor',
    'sin_csp',
    'cookie_insegura',
    'cors_laxo',
    'banner_version',
    'libreria_vulnerable',
    'error_verboso',
)
# Siempre: 8443 sirve un certificado de la CA del laboratorio, que ningún cliente público
# conoce. La compuerta confía en ella (solo en laboratorio); testssl va directo y no.
# Y la configuración TLS por defecto de Python (CBC, sin HSTS, sin OCSP ni CAA) y la cookie
# de sesión sin `Secure` servida por HTTPS son debilidades reales: también son retos.
FIJAS = ('tls_no_confiable', 'tls_configuracion', 'cookie_sin_secure')
POR_SEMILLA = 8
RECURSOS = ('pedidos', 'facturas', 'citas', 'perfiles', 'envios', 'contratos')
USUARIOS = ('ana', 'beto')
PUERTO_HTTP = 8080
PUERTO_TLS = 8443

# Retos N5 (siempre presentes; que estén EN ALCANCE lo decide la autorización, no la app):
#  - cuenta `carla` con una clave débil que la semilla elige de esta lista pública, para
#    `auth.fuerza_bruta`;
#  - el recurso acepta PUT del campo `nota` sin autorización, para `explotacion.escritura`.
CLAVES_DEBILES = (
    'Primavera2024', '123456', 'password', 'qwerty123', 'admin1234', 'Bogota2024',
    'Verano2023', 'cambiar123', 'Medellin01', 'sembrada123', 'Otono2024', 'Invierno22',
)  # fmt: skip


def cuenta_debil(semilla: str) -> tuple[str, str]:
    """(correo, clave) de la cuenta de clave débil. La clave sale de CLAVES_DEBILES según la
    semilla: rota, pero siempre está en la lista pública que usa la fuerza bruta."""
    r = _rng(semilla, 'cred_debil')
    return 'carla@sembrada.lab.test', r.choice(CLAVES_DEBILES)


def _rng(semilla: str, etiqueta: str) -> random.Random:
    return random.Random(hashlib.sha256(f'{semilla}:{etiqueta}'.encode()).digest())


def _hex(r: random.Random, n: int) -> str:
    return ''.join(r.choice('0123456789abcdef') for _ in range(n))


def _token(r: random.Random, n: int, alfabeto: str = string.ascii_letters + string.digits) -> str:
    return ''.join(r.choice(alfabeto) for _ in range(n))


def configuracion(semilla: str) -> dict:
    r = _rng(semilla, 'config')
    activas = sorted(r.sample(FAMILIAS, POR_SEMILLA)) + list(FIJAS)
    recurso = r.choice(RECURSOS)
    ids = r.sample(range(100, 999), len(USUARIOS))
    return {
        'activas': activas,
        'js': f'/static/app.{_hex(r, 8)}.js',
        'jquery': '/static/jquery-1.8.3.min.js',
        'respaldo': r.choice(('backup', 'backups', 'dump')),
        'listado': r.choice(('files', 'uploads', 'reports', 'exports', 'archive')),
        'swagger': r.choice(('/openapi.json', '/swagger.json', '/api-docs', '/v3/api-docs')),
        'recurso': recurso,
        'ids': dict(zip(USUARIOS, ids, strict=True)),
        'informe': f'/informe-{_hex(r, 4)}',
        'aws': 'AKIA' + _token(r, 16, string.ascii_uppercase + '234567'),
        'aws_secreto': _token(r, 40),
        'clave_db': _token(r, 18),
    }


def cuentas(semilla: str) -> dict[str, tuple[str, str]]:
    """usuario -> (correo, clave). Derivadas de la semilla: el contenedor y la CLI las
    calculan igual sin pasarlas por ningún lado."""
    out = {}
    for u in USUARIOS:
        clave = hmac.new(semilla.encode(), f'clave:{u}'.encode(), 'sha256').hexdigest()[:20]
        out[u] = (f'{u}@sembrada.lab.test', clave)
    return out


def clave(semilla: str) -> dict:
    """Clave del benchmark en el formato de `bench.evaluar`."""
    c = configuracion(semilla)
    rutas = ['descubrimiento.rutas', 'vuln.plantillas_no_intrusivas']
    pasivas = ['vuln.dast_pasivo', 'vuln.plantillas_no_intrusivas']
    todas = {
        'env_expuesto': {
            'tecnicas': rutas,
            'url': [r'/\.env$'],
            'titulo': [r'\.env', 'environment'],
        },
        'git_expuesto': {'tecnicas': rutas, 'url': [r'/\.git/'], 'titulo': ['git']},
        'respaldo': {'tecnicas': rutas, 'url': [f'/{c["respaldo"]}/?$']},
        'listado': {
            'tecnicas': [*rutas, 'vuln.dast_pasivo'],
            'url': [f'/{c["listado"]}/?$'],
            'titulo': ['directory (listing|browsing)', 'listado de directorio'],
        },
        'metricas': {'tecnicas': rutas, 'url': ['/metrics'], 'titulo': ['prometheus']},
        'swagger': {
            'tecnicas': rutas,
            'url': [c['swagger'].replace('.', r'\.') + '$'],
            'titulo': ['swagger', 'openapi'],
        },
        'secreto_js': {
            'tecnicas': ['secretos.js_publico'],
            'url': [r'/static/app\.[0-9a-f]+\.js'],
        },
        'idor': {'tecnicas': ['authz.idor'], 'url': [f'/api/{c["recurso"]}/\\d+']},
        'sin_csp': {'tecnicas': pasivas, 'titulo': ['content security policy', r'\bcsp\b']},
        'cookie_insegura': {'tecnicas': pasivas, 'titulo': ['httponly']},
        'cors_laxo': {'tecnicas': pasivas, 'titulo': ['cross-domain', 'cors']},
        'banner_version': {
            'tecnicas': [*pasivas, 'descubrimiento.tecnologias'],
            'titulo': ['server leaks version', 'apache/2\\.4'],
        },
        'libreria_vulnerable': {
            'tecnicas': [*pasivas, 'descubrimiento.tecnologias'],
            'titulo': ['vulnerable js', 'jquery'],
        },
        'error_verboso': {
            'tecnicas': pasivas,
            'titulo': ['error disclosure', 'debug error', 'traceback', 'stack trace'],
        },
        'tls_configuracion': {
            'tecnicas': ['tls.escaneo', *pasivas],
            'titulo': [
                'cipher',
                'lucky13',
                'hsts',
                'strict-transport',
                'overall_grade',
                'caa',
                'revocation',
            ],
        },
        'cookie_sin_secure': {
            'tecnicas': pasivas,
            'titulo': ['without secure flag', 'secure flag'],
        },
        'tls_no_confiable': {
            'tecnicas': ['tls.escaneo'],
            'titulo': ['chain_of_trust', 'self.signed', 'not trusted', 'no confiable'],
        },
    }
    return {
        'version': 1,
        'total_retos': len(c['activas']),
        'retos': {f: todas[f] for f in c['activas']},
    }
