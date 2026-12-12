"""Enmascarado de secretos y datos personales ANTES de escribir a disco o mostrar al agente
(Ley 1581: dato mínimo; PLAN §1.9). Lo que sale de aquí puede ir a la bitácora, a los
hallazgos y al reporte. La evidencia también se enmascara y además se cifra.

Se enmascara de más a propósito: un falso positivo cuesta legibilidad; un falso negativo
deja una credencial del cliente en un archivo que se entrega.
"""

from __future__ import annotations

import re
from collections.abc import Callable

MASCARA = '***'

# Claves de objetos (JSON, cabeceras, formularios) cuyo valor nunca se conserva. Se
# comparan sin separadores ni mayúsculas: `accessToken`, `access_token` y `Access-Token`
# son la misma clave. Las cortas van exactas para no tapar `shipping` por `pin`.
_SUBCADENAS_SENSIBLES = (
    'pass',
    'secret',
    'token',
    'apikey',
    'accesskey',
    'privatekey',
    'authorization',
    'cookie',
    'credential',
    'contrasena',
    'contraseña',
    'clave',
    'cvv',
    'cardnumber',
    'tarjeta',
    'cedula',
    'sessionid',
    'securityanswer',
)
_EXACTAS_SENSIBLES = {'otp', 'totp', 'pin', 'session', 'sid', 'ssn', 'answer'}


def clave_sensible(clave: str) -> bool:
    k = re.sub(r'[^a-zñ0-9]', '', clave.lower())
    return k in _EXACTAS_SENSIBLES or any(s in k for s in _SUBCADENAS_SENSIBLES)


def _luhn(digitos: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digitos)):
        n = int(c)
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _tarjeta(m: re.Match) -> str:
    d = re.sub(r'\D', '', m.group(0))
    return f'{MASCARA}{d[-4:]}' if 13 <= len(d) <= 19 and _luhn(d) else m.group(0)


def _correo(m: re.Match) -> str:
    return f'{m.group(1)[:1]}{MASCARA}@{m.group(2)}'


# (tipo, patrón, reemplazo). El orden importa: lo más específico primero.
_REGLAS: list[tuple[str, re.Pattern, str | Callable[[re.Match], str]]] = [
    (
        'llave_privada',
        re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----', re.S),
        '-----PRIVATE KEY ' + MASCARA + '-----',
    ),
    ('jwt', re.compile(r'\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{0,}'), 'eyJ' + MASCARA),
    (
        'cabecera_auth',
        re.compile(
            r'(?i)\b(authorization|proxy-authorization)(["\']?\s*[:=]\s*["\']?)[^\r\n"\'\\]+'
        ),
        r'\1\2' + MASCARA,
    ),
    (
        'cookie',
        re.compile(r'(?i)\b(set-cookie|cookie)(["\']?\s*[:=]\s*["\']?)[^\r\n"\'\\]+'),
        r'\1\2' + MASCARA,
    ),
    (
        'bearer',
        re.compile(r'(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}'),
        r'\1 ' + MASCARA,
    ),
    ('aws', re.compile(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b'), r'\1' + MASCARA),
    ('gcp', re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'), 'AIza' + MASCARA),
    ('github', re.compile(r'\b(gh[pousr]_)[A-Za-z0-9]{30,}\b'), r'\1' + MASCARA),
    ('slack', re.compile(r'\b(xox[abposr]-)[A-Za-z0-9-]{10,}\b'), r'\1' + MASCARA),
    ('stripe', re.compile(r'\b((?:sk|rk)_(?:live|test)_)[A-Za-z0-9]{10,}\b'), r'\1' + MASCARA),
    (
        'asignacion',
        re.compile(
            r'(?i)(["\']?[\w-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|clave)[\w-]*["\']?\s*[:=]\s*)'
            r'(["\']?)[^\s"\',;&}\\]{3,}\2'
        ),
        r'\1\2' + MASCARA + r'\2',
    ),
    (
        'url_credencial',
        re.compile(r'(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@'),
        r'\1' + MASCARA + '@',
    ),
    ('correo', re.compile(r'\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b'), _correo),
    ('tarjeta', re.compile(r'\b(?:\d[ -]?){12,18}\d\b'), _tarjeta),
]


def enmascarar(texto: str) -> str:
    for _, patron, reemplazo in _REGLAS:
        texto = patron.sub(reemplazo, texto)
    return texto


def detectar(texto: str) -> list[str]:
    """Tipos de dato sensible presentes (sin devolver los valores)."""
    hallados = []
    for tipo, patron, reemplazo in _REGLAS:
        for m in patron.finditer(texto):
            if callable(reemplazo) and reemplazo(m) == m.group(0):
                continue  # p. ej. números que no pasan Luhn
            hallados.append(tipo)
            break
    return hallados


def enmascarar_obj(v):
    """Recorre dicts/listas: borra el valor de claves sensibles y enmascara los textos."""
    if isinstance(v, dict):
        return {
            k: MASCARA if isinstance(k, str) and clave_sensible(k) and x else enmascarar_obj(x)
            for k, x in v.items()
        }
    if isinstance(v, list):
        return [enmascarar_obj(x) for x in v]
    if isinstance(v, str):
        return enmascarar(v)
    return v


def enmascarar_documento(texto: str) -> str:
    """Como `enmascarar`, pero conserva la estructura de JSON y JSONL: se enmascara cada
    objeto ya decodificado, así una regla no puede comerse un escape y dejar JSON roto
    (la evidencia tiene que poder releerse para reproducir un hallazgo)."""
    import json

    try:
        return json.dumps(enmascarar_obj(json.loads(texto)), ensure_ascii=False)
    except (json.JSONDecodeError, RecursionError):
        pass
    lineas = []
    for linea in texto.splitlines():
        if linea.lstrip().startswith(('{', '[')):
            try:
                lineas.append(json.dumps(enmascarar_obj(json.loads(linea)), ensure_ascii=False))
                continue
            except (json.JSONDecodeError, RecursionError):
                pass
        lineas.append(enmascarar(linea))
    return '\n'.join(lineas) + ('\n' if texto.endswith('\n') else '')
