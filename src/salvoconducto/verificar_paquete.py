#!/usr/bin/env python3
"""Verificador autocontenido de un paquete de bitácora de salvoconducto.

Solo usa la biblioteca estándar de Python 3, para que el cliente, su abogado o un perito
lo corran sin instalar nada:   python3 verificar.py <carpeta-del-paquete>

Comprueba: la cadena de hashes (SHA-256 sobre JSON canónico RFC 8785), el orden de las
entradas y la firma Ed25519 de cada punto de control. Los sellos RFC 3161 de tsr/ se
verifican aparte con OpenSSL (ver LEEME.txt).

La verificación Ed25519 sigue el código de referencia del RFC 8032, sección 6
(Copyright IETF Trust, licencia BSD simplificada).
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

# ---------------------------------------------------------------- Ed25519 (RFC 8032 §6)
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
modp_sqrt_m1 = pow(2, (p - 1) // 4, p)


def _add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def _recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * modp_sqrt_m1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


g_y = 4 * pow(5, p - 2, p) % p
g_x = _recover_x(g_y, 0)
G = (g_x, g_y, 1, g_x * g_y % p)


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)


def ed25519_verify(public, msg, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    A = _decompress(public)
    Rs = signature[:32]
    R = _decompress(Rs)
    if not A or not R:
        return False
    s = int.from_bytes(signature[32:], 'little')
    if s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(Rs + public + msg).digest(), 'little') % L
    return _equal(_mul(s, G), _add(R, _mul(h, A)))


# ---------------------------------------------------------------- JSON canónico
def canonico(obj):
    # Equivale a RFC 8785 para el subconjunto que escribe salvoconducto:
    # claves ASCII, sin números de punto flotante.
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def main(carpeta):
    problemas = []
    prev, por_seq = '0' * 64, {}
    lineas = (carpeta / 'bitacora.jsonl').read_text(encoding='utf-8').splitlines()
    for n, linea in enumerate(lineas):
        e = json.loads(linea)
        h = e.pop('hash', None)
        if e.get('seq') != n:
            problemas.append(f'linea {n + 1}: seq fuera de orden')
        if e.get('prev') != prev:
            problemas.append(f'linea {n + 1}: la cadena se rompe')
        if hashlib.sha256(canonico(e)).hexdigest() != h:
            problemas.append(f'linea {n + 1}: entrada alterada')
        por_seq[n], prev = h, h
    llave = (carpeta / 'llave_publica.txt').read_text().strip()
    cps_path = carpeta / 'checkpoints.jsonl'
    cps = cps_path.read_text(encoding='utf-8').splitlines() if cps_path.exists() else []
    for n, linea in enumerate(cps):
        cp = json.loads(linea)
        firma = base64.b64decode(cp.pop('firma', ''))
        if cp.get('llave_publica') != llave:
            problemas.append(f'checkpoint {n + 1}: firmado con otra llave')
        if not ed25519_verify(base64.b64decode(cp['llave_publica']), canonico(cp), firma):
            problemas.append(f'checkpoint {n + 1}: firma invalida')
        if cp['seq'] >= 0 and por_seq.get(cp['seq']) != cp['head_hash']:
            problemas.append(f'checkpoint {n + 1}: head_hash no coincide')
    print(f'{len(lineas)} entradas, {len(cps)} puntos de control')
    if problemas:
        print('NO INTEGRA:')
        for x in problemas:
            print(' -', x)
        return 1
    print('INTEGRA: la cadena y las firmas son validas')
    return 0


if __name__ == '__main__':
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else '.')))
