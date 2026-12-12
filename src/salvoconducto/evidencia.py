"""Evidencia cifrada con age (pyrage), una llave por encargo (PLAN §1.9).

- Todo se enmascara ANTES de cifrar: ni siquiera la copia cifrada guarda credenciales
  del cliente en claro.
- La llave vive FUERA de la carpeta del encargo (`$XDG_DATA_HOME/salvoconducto/llaves-evidencia/`):
  copiar o respaldar el encargo no se lleva la llave.
- Sobrescribir archivos no borra nada en un SSD (lo dice el manual de `shred`), así que
  el borrado es criptográfico: destruir la llave deja la evidencia ilegible.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pyrage
from pyrage import x25519

from salvoconducto.enmascarar import enmascarar_documento


def dir_llaves() -> Path:
    base = os.environ.get('XDG_DATA_HOME') or str(Path.home() / '.local' / 'share')
    d = Path(base) / 'salvoconducto' / 'llaves-evidencia'
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


@dataclass(frozen=True)
class Pieza:
    archivo: str  # nombre dentro de evidencia/, termina en .age
    sha256: str  # del contenido ENMASCARADO en claro: lo que la bitácora atestigua
    bytes: int


class Boveda:
    def __init__(self, carpeta: Path, auth_id: str, dir_llave: Path | None = None):
        self.carpeta = carpeta
        d = dir_llave or dir_llaves()
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.ruta_llave = d / f'{auth_id}.age-key'

    def _identidad(self, crear: bool) -> x25519.Identity:
        if self.ruta_llave.exists():
            return x25519.Identity.from_str(self.ruta_llave.read_text(encoding='ascii').strip())
        if not crear:
            raise FileNotFoundError(
                f'la llave de evidencia no existe ({self.ruta_llave}): fue destruida o nunca se creó'
            )
        ident = x25519.Identity.generate()
        fd = os.open(self.ruta_llave, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='ascii') as f:
            f.write(str(ident) + '\n')
        return ident

    def guardar(self, nombre: str, contenido: str | bytes) -> Pieza:
        texto = contenido.decode('utf-8', 'replace') if isinstance(contenido, bytes) else contenido
        plano = enmascarar_documento(texto).encode('utf-8')
        ident = self._identidad(crear=True)
        self.carpeta.mkdir(parents=True, exist_ok=True)
        archivo = f'{datetime.now(UTC):%Y%m%dT%H%M%S%f}-{nombre}.age'
        (self.carpeta / archivo).write_bytes(pyrage.encrypt(plano, [ident.to_public()]))
        return Pieza(archivo, hashlib.sha256(plano).hexdigest(), len(plano))

    def leer(self, archivo: str) -> str:
        if '/' in archivo or not archivo.endswith('.age'):
            raise ValueError('nombre de evidencia inválido')
        datos = (self.carpeta / archivo).read_bytes()
        return pyrage.decrypt(datos, [self._identidad(crear=False)]).decode('utf-8')

    def destruir_llave(self) -> bool:
        """Borrado criptográfico. Irreversible: después de esto la evidencia es ruido."""
        if not self.ruta_llave.exists():
            return False
        self.ruta_llave.unlink()
        return True
