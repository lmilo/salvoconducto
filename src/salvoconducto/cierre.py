"""Cierre del encargo con borrado criptográfico de la evidencia.

Orden, y por qué:
1. La bitácora tiene que estar íntegra ANTES de tocar nada: no se cierra sobre una cadena rota.
2. Se destruye la llave age (borrar la llave es borrar la evidencia; sobrescribir los .age
   no sirve en SSD). Se comprueba que ya no se puede descifrar nada.
3. El cierre se anota y se cierra con un punto de control firmado, para que el paquete
   exportado DESPUÉS incluya la constancia de la destrucción.
4. `cierre.json` marca el encargo: desde ahí la CLI no corre nada más contra el objetivo.

Lo que se conserva: autorización, plan, bitácora, hallazgos y reportes (todo enmascarado)
durante el plazo pactado. Los .age quedan como ruido ilegible.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from salvoconducto import bitacora as bit
from salvoconducto.encargo import Encargo
from salvoconducto.evidencia import Boveda

MARCA = 'cierre.json'


class CierreError(RuntimeError):
    pass


@dataclass
class Cierre:
    auth_id: str
    ts: str
    llave_destruida: bool
    piezas_ilegibles: int
    punto_de_control: dict
    paquete: str
    paquete_sha256: str


def cerrado(e: Encargo) -> dict | None:
    m = e.raiz / MARCA
    return json.loads(m.read_text('utf-8')) if m.exists() else None


def _destruir(ruta: Path) -> bool:
    """Sobrescribe y borra la llave. En SSD la sobrescritura no garantiza nada; la llave es
    diminuta y vive fuera del encargo, así que lo que importa es que no haya copias
    (respaldos del directorio de llaves: ver README)."""
    if not ruta.exists():
        return False
    tam = ruta.stat().st_size
    with ruta.open('r+b') as f:
        f.write(os.urandom(max(tam, 64)))
        f.flush()
        os.fsync(f.fileno())
    ruta.unlink()
    return True


def cerrar(
    e: Encargo,
    b: bit.Bitacora,
    llave_publica: str,
    boveda: Boveda,
    sellar: Callable[[dict], object] | None = None,
) -> Cierre:
    if cerrado(e):
        raise CierreError(f'el encargo {e.id} ya está cerrado')
    probs = bit.verificar(e.bitacora, llave_publica)
    if probs:
        raise CierreError('la bitácora no está íntegra; no se cierra:\n' + '\n'.join(probs))

    piezas = sorted(p.name for p in e.evidencia.glob('*.age')) if e.evidencia.exists() else []
    destruida = _destruir(boveda.ruta_llave)
    for nombre in piezas[:1]:  # basta una: todas usan la misma llave
        try:
            boveda.leer(nombre)
        except FileNotFoundError:
            pass
        else:
            raise CierreError('la evidencia todavía se puede descifrar; revisa la llave')

    b.anotar(
        'evento',
        nota='cierre del encargo: llave de evidencia destruida',
        llave_destruida=destruida,
        piezas_ilegibles=len(piezas),
    )
    cp = b.punto_de_control('cierre del encargo')
    if sellar is not None:
        sellar(cp)
    destino = e.reportes / f'bitacora-{e.id}-cierre.zip'
    bit.exportar(e.bitacora, destino, llave_publica)
    if probs := bit.verificar(e.bitacora, llave_publica):
        raise CierreError('la bitácora quedó no íntegra tras el cierre:\n' + '\n'.join(probs))

    c = Cierre(
        e.id,
        datetime.now(UTC).isoformat(),
        destruida,
        len(piezas),
        {'seq': cp['seq'], 'head_hash': cp['head_hash']},
        str(destino),
        hashlib.sha256(destino.read_bytes()).hexdigest(),
    )
    (e.raiz / MARCA).write_text(json.dumps(asdict(c), indent=1, ensure_ascii=False), 'utf-8')
    return c
