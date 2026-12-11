"""Llave Ed25519 del operador. Firma los puntos de control de la bitácora y el plan; su
parte pública va dentro de la autorización firmada (firma pactada, Decreto 2364/2012
art. 7). La privada vive en $XDG_CONFIG_HOME/salvoconducto/ con permisos 600 y, si
existe SALVOCONDUCTO_CLAVE, cifrada con esa frase."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def dir_config() -> Path:
    base = os.environ.get('XDG_CONFIG_HOME') or str(Path.home() / '.config')
    return Path(base) / 'salvoconducto'


def ruta_llave() -> Path:
    return Path(os.environ.get('SALVOCONDUCTO_LLAVE') or dir_config() / 'operador.ed25519.pem')


def _cifrado():
    frase = os.environ.get('SALVOCONDUCTO_CLAVE')
    if frase:
        return serialization.BestAvailableEncryption(frase.encode())
    return serialization.NoEncryption()


def crear(ruta: Path | None = None, sobrescribir: bool = False) -> Path:
    ruta = ruta or ruta_llave()
    if ruta.exists() and not sobrescribir:
        raise FileExistsError(f'ya existe una llave en {ruta}')
    ruta.parent.mkdir(parents=True, exist_ok=True)
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, _cifrado())
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(pem)
    return ruta


def privada(ruta: Path | None = None) -> Ed25519PrivateKey:
    ruta = ruta or ruta_llave()
    frase = os.environ.get('SALVOCONDUCTO_CLAVE')
    k = serialization.load_pem_private_key(ruta.read_bytes(), frase.encode() if frase else None)
    if not isinstance(k, Ed25519PrivateKey):
        raise TypeError('la llave del operador no es Ed25519')
    return k


def publica_b64(k: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    pub = k.public_key() if isinstance(k, Ed25519PrivateKey) else k
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def publica_de_b64(b64: str) -> Ed25519PublicKey:
    raw = base64.b64decode(b64, validate=True)
    if len(raw) != 32:
        raise ValueError('llave pública Ed25519 inválida (se esperan 32 bytes)')
    return Ed25519PublicKey.from_public_bytes(raw)


def firmar(k: Ed25519PrivateKey, datos: bytes) -> str:
    return base64.b64encode(k.sign(datos)).decode()


def verificar(pub_b64: str, datos: bytes, firma_b64: str) -> bool:
    try:
        publica_de_b64(pub_b64).verify(base64.b64decode(firma_b64), datos)
        return True
    except (InvalidSignature, ValueError):
        return False
