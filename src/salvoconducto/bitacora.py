"""Bitácora solo-anexar, encadenada por hash, con puntos de control firmados (Ed25519) y
sello de tiempo RFC 3161. Es el respaldo legal del usuario: se anotan las acciones, los
bloqueos del guardián y el pasivo previo a la firma.

Reglas de formato para que `verificar.py` (solo stdlib) reproduzca cada hash:
- claves ASCII y sin números de punto flotante (se guardan como texto);
- hash = SHA-256 del JSON canónico (RFC 8785) de la entrada sin el campo `hash`.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from salvoconducto import llaves

GENESIS = '0' * 64
TIPOS = {'evento', 'pasivo', 'accion', 'bloqueo', 'control', 'contacto', 'hallazgo', 'simulacro'}
TSA_POR_DEFECTO = ('https://freetsa.org/tsr', 'http://timestamp.sectigo.com')


def _sanear(v):
    """Garantiza el subconjunto JSON que verificar.py canoniza igual que RFC 8785."""
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if not isinstance(k, str) or not k.isascii():
                raise ValueError(f'clave no ASCII en la bitácora: {k!r}')
            out[k] = _sanear(x)
        return out
    if isinstance(v, (list, tuple)):
        return [_sanear(x) for x in v]
    if v is None or isinstance(v, (str, int, bool)):
        return v
    return str(v)


def _hash(entrada: dict) -> str:
    return hashlib.sha256(rfc8785.dumps(entrada)).hexdigest()


class Bitacora:
    def __init__(self, carpeta: Path, auth_id: str, llave: Ed25519PrivateKey | None = None):
        self.carpeta = carpeta
        self.auth_id = auth_id
        self.llave = llave
        self.archivo = carpeta / 'bitacora.jsonl'
        self.checkpoints = carpeta / 'checkpoints.jsonl'
        self.tsr = carpeta / 'tsr'
        carpeta.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _cerrojo(self) -> Iterator[None]:
        with open(self.carpeta / '.cerrojo', 'w') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _ultima(self) -> dict | None:
        if not self.archivo.exists() or self.archivo.stat().st_size == 0:
            return None
        with self.archivo.open('rb') as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell() - 1
            while pos > 0:
                f.seek(pos - 1)
                if f.read(1) == b'\n':
                    break
                pos -= 1
            f.seek(max(pos, 0))
            return json.loads(f.readline())

    def anotar(self, tipo: str, **campos) -> dict:
        if tipo not in TIPOS:
            raise ValueError(f'tipo de entrada desconocido: {tipo}')
        with self._cerrojo():
            ult = self._ultima()
            entrada = _sanear(
                {
                    'seq': (ult['seq'] + 1) if ult else 0,
                    'ts': datetime.now(UTC).isoformat(timespec='microseconds'),
                    'mono_ns': time.monotonic_ns(),
                    'prev': ult['hash'] if ult else GENESIS,
                    'auth_id': self.auth_id,
                    'operador': llaves.publica_b64(self.llave) if self.llave else None,
                    'tipo': tipo,
                    **campos,
                }
            )
            entrada['hash'] = _hash(entrada)
            with self.archivo.open('a', encoding='utf-8') as f:
                f.write(json.dumps(entrada, ensure_ascii=False, separators=(',', ':')) + '\n')
                f.flush()
                os.fsync(f.fileno())
            return entrada

    def punto_de_control(self, motivo: str) -> dict:
        if self.llave is None:
            raise RuntimeError('hace falta la llave del operador para firmar el punto de control')
        ult = self._ultima()
        cp = {
            'seq': ult['seq'] if ult else -1,
            'head_hash': ult['hash'] if ult else GENESIS,
            'auth_id': self.auth_id,
            'ts': datetime.now(UTC).isoformat(timespec='seconds'),
            'motivo': motivo,
            'llave_publica': llaves.publica_b64(self.llave),
        }
        cp['firma'] = llaves.firmar(self.llave, rfc8785.dumps(cp))
        with self.checkpoints.open('a', encoding='utf-8') as f:
            f.write(json.dumps(cp, ensure_ascii=False, separators=(',', ':')) + '\n')
        return cp

    def sellar(self, cp: dict, tsas: tuple[str, ...] = TSA_POR_DEFECTO) -> list[Path]:
        """Pide sello RFC 3161 del head_hash a cada TSA. Requiere el extra `tsa`.
        Un TSA caído no invalida la bitácora: se anota y se sigue con los otros."""
        from salvoconducto import tsa

        self.tsr.mkdir(exist_ok=True)
        hechos = []
        digest = bytes.fromhex(cp['head_hash'])
        for url in tsas:
            try:
                der = tsa.sellar(url, digest)
            except Exception as e:  # noqa: BLE001
                self.anotar('evento', nota=f'TSA {url} falló: {type(e).__name__}')
                continue
            nombre = url.split('//', 1)[1].split('/', 1)[0]
            p = self.tsr / f'{cp["seq"]}-{nombre}.tsr'
            p.write_bytes(der)
            hechos.append(p)
        return hechos


# ---------------------------------------------------------------- verificación


def verificar(carpeta: Path, llave_publica: str | None = None) -> list[str]:
    """Lista de problemas; vacía = íntegra. Misma lógica que verificar.py del paquete."""
    problemas: list[str] = []
    archivo = carpeta / 'bitacora.jsonl'
    if not archivo.exists():
        return ['no existe bitacora.jsonl']
    por_seq: dict[int, str] = {}
    prev = GENESIS
    for n, linea in enumerate(archivo.read_text(encoding='utf-8').splitlines()):
        try:
            e = json.loads(linea)
        except json.JSONDecodeError:
            problemas.append(f'línea {n + 1}: JSON inválido')
            break
        h = e.pop('hash', None)
        if e.get('seq') != n:
            problemas.append(
                f'línea {n + 1}: seq {e.get("seq")} fuera de orden (falta o sobra una entrada)'
            )
        if e.get('prev') != prev:
            problemas.append(f'línea {n + 1}: la cadena se rompe (prev no coincide)')
        if _hash(e) != h:
            problemas.append(f'línea {n + 1}: el hash no coincide (entrada alterada)')
        por_seq[n] = h
        prev = h
    cps = carpeta / 'checkpoints.jsonl'
    if cps.exists():
        for n, linea in enumerate(cps.read_text(encoding='utf-8').splitlines()):
            cp = json.loads(linea)
            firma = cp.pop('firma', '')
            if llave_publica and cp.get('llave_publica') != llave_publica:
                problemas.append(f'checkpoint {n + 1}: lo firmó otra llave')
            if not llaves.verificar(cp.get('llave_publica', ''), rfc8785.dumps(cp), firma):
                problemas.append(f'checkpoint {n + 1}: firma inválida')
            s = cp.get('seq', -1)
            if s >= 0 and por_seq.get(s) != cp.get('head_hash'):
                problemas.append(f'checkpoint {n + 1}: el head_hash no coincide con la entrada {s}')
    return problemas


def exportar(carpeta: Path, destino: Path, llave_publica: str) -> Path:
    """Paquete para el cliente: formato original (CGP art. 247) + verificador autocontenido."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    verificador = Path(__file__).parent / 'verificar_paquete.py'
    with zipfile.ZipFile(destino, 'w', zipfile.ZIP_DEFLATED) as z:
        for nombre in ('bitacora.jsonl', 'checkpoints.jsonl'):
            if (carpeta / nombre).exists():
                z.write(carpeta / nombre, nombre)
        if (carpeta / 'tsr').is_dir():
            for p in sorted((carpeta / 'tsr').iterdir()):
                z.write(p, f'tsr/{p.name}')
        z.writestr('llave_publica.txt', llave_publica + '\n')
        z.write(verificador, 'verificar.py')
        z.writestr('LEEME.txt', LEEME)
    return destino


LEEME = """Paquete de bitácora de salvoconducto
=====================================
bitacora.jsonl     cada acción, bloqueo y evento, encadenados por SHA-256
checkpoints.jsonl  puntos de control firmados con Ed25519 por el auditor
tsr/               sellos de tiempo RFC 3161 del head_hash (terceros)
llave_publica.txt  la llave pactada en la autorización

Verificar (solo Python 3, sin dependencias):   python3 verificar.py .
Verificar un sello con OpenSSL:
  printf %s <head_hash> | xxd -r -p > head_hash.bin
  openssl ts -verify -data head_hash.bin -in tsr/<archivo>.tsr -CAfile <cadena-del-TSA>.pem
"""
