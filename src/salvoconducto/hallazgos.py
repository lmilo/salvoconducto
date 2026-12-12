"""Hallazgos del motor activo y del agente, con CVSS 4.0.

Reglas (PLAN §6, falsos positivos):
- Lo que dijo un escáner (`origen: escaner`) queda `sin_verificar` hasta que el
  verificador lo reproduzca solo con los pasos escritos. Lo que no se reproduce baja a
  `sospecha`. El reporte separa lo verificado de lo que solo afirmó una herramienta.
- El puntaje es CVSS 4.0 calculado desde el vector (`cvss`, Red Hat). No se inventa un
  vector a partir de la severidad de un escáner: sin vector, el reporte lo dice.
- Todo texto se enmascara al entrar: hallazgos.json puede ir al reporte tal cual.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from cvss import CVSS4
from cvss.exceptions import CVSSError
from pydantic import BaseModel, Field, field_validator

from salvoconducto.enmascarar import enmascarar, enmascarar_obj

Severidad = Literal['critica', 'alta', 'media', 'baja', 'info']
Estado = Literal['sin_verificar', 'verificado', 'sospecha', 'descartado']
ORDEN_SEVERIDAD: list[str] = ['critica', 'alta', 'media', 'baja', 'info']

_SEV_CVSS = {
    'Critical': 'critica',
    'High': 'alta',
    'Medium': 'media',
    'Low': 'baja',
    'None': 'info',
}
_SEV_HERRAMIENTA = {
    'critical': 'critica',
    'high': 'alta',
    'medium': 'media',
    'moderate': 'media',
    'low': 'baja',
    'info': 'info',
    'informational': 'info',
    'unknown': 'info',
    # Las propias: `hallazgos agregar --severidad` las recibe en español. Sin ellas, lo que
    # registra el agente caía a info y la cobertura daba «cumple» con fallas verificadas.
    'critica': 'critica',
    'crítica': 'critica',
    'alta': 'alta',
    'media': 'media',
    'baja': 'baja',
}


def severidad_de(etiqueta: str | None) -> Severidad:
    return _SEV_HERRAMIENTA.get((etiqueta or '').strip().lower(), 'info')  # type: ignore[return-value]


def puntuar(vector: str) -> tuple[float, Severidad, str]:
    """(puntaje, severidad, vector limpio). Lanza ValueError si el vector no es CVSS 4.0."""
    try:
        c = CVSS4(vector.strip())
    except CVSSError as e:
        raise ValueError(f'vector CVSS 4.0 inválido: {e}') from e
    return float(c.base_score), _SEV_CVSS[c.severity], c.clean_vector()


class RefEvidencia(BaseModel):
    archivo: str
    sha256: str
    nota: str | None = None


class Hallazgo(BaseModel):
    id: str = ''
    huella: str = ''
    tecnica: str
    herramienta: str
    origen: Literal['escaner', 'agente'] = 'escaner'
    regla: str | None = None  # id de plantilla / regla de la herramienta
    host: str
    url: str | None = None
    titulo: str
    descripcion: str = ''
    severidad_herramienta: Severidad = 'info'
    cvss_vector: str | None = None
    cvss_puntaje: float | None = None
    severidad: Severidad = 'info'
    estado: Estado = 'sin_verificar'
    referencias: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    pasos: list[str] = Field(default_factory=list)  # reproducción, solo con la CLI
    remediacion: str | None = None
    datos: dict = Field(default_factory=dict)  # extracto enmascarado de la herramienta
    evidencia: list[RefEvidencia] = Field(default_factory=list)
    notas: list[str] = Field(default_factory=list)
    visto: int = 1
    creado: datetime = Field(default_factory=lambda: datetime.now(UTC))
    actualizado: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator('titulo', 'descripcion', 'url', 'remediacion')
    @classmethod
    def _sin_secretos(cls, v: str | None) -> str | None:
        return enmascarar(v) if v else v

    @field_validator('datos')
    @classmethod
    def _datos_enmascarados(cls, v: dict) -> dict:
        return enmascarar_obj(v)

    @field_validator('pasos', 'notas')
    @classmethod
    def _lista_enmascarada(cls, v: list[str]) -> list[str]:
        return [enmascarar(x) for x in v]

    def calcular_huella(self) -> str:
        base = '|'.join(
            [self.tecnica, self.herramienta, self.regla or self.titulo, self.host, self.url or '']
        )
        return hashlib.sha256(base.encode()).hexdigest()[:16]

    def con_vector(self, vector: str) -> Hallazgo:
        puntaje, sev, limpio = puntuar(vector)
        self.cvss_vector, self.cvss_puntaje, self.severidad = limpio, puntaje, sev
        return self


class Almacen:
    """hallazgos.json del encargo. Deduplica por huella: el mismo hallazgo en dos corridas
    suma `visto` y evidencia, no crea otro."""

    def __init__(self, ruta: Path):
        self.ruta = ruta

    @contextmanager
    def _cerrojo(self) -> Iterator[None]:
        """Leer-modificar-escribir en exclusiva: el barrido y el agente agregan a la vez."""
        self.ruta.parent.mkdir(parents=True, exist_ok=True)
        with open(self.ruta.with_suffix('.cerrojo'), 'w') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def cargar(self) -> list[Hallazgo]:
        if not self.ruta.exists():
            return []
        return [Hallazgo.model_validate(x) for x in json.loads(self.ruta.read_text('utf-8'))]

    def _guardar(self, hs: list[Hallazgo]) -> None:
        tmp = self.ruta.with_suffix(f'.{os.getpid()}.tmp')
        tmp.write_text(
            json.dumps([h.model_dump(mode='json') for h in hs], ensure_ascii=False, indent=1),
            encoding='utf-8',
        )
        os.replace(tmp, self.ruta)

    def agregar(self, nuevos: list[Hallazgo]) -> tuple[int, int]:
        """(nuevos, repetidos)."""
        with self._cerrojo():
            return self._agregar(nuevos)

    def _agregar(self, nuevos: list[Hallazgo]) -> tuple[int, int]:
        hs = self.cargar()
        por_huella = {h.huella: h for h in hs}
        n = r = 0
        for h in nuevos:
            h.huella = h.huella or h.calcular_huella()
            if (previo := por_huella.get(h.huella)) is not None:
                previo.visto += 1
                previo.evidencia += [e for e in h.evidencia if e not in previo.evidencia]
                previo.actualizado = datetime.now(UTC)
                r += 1
                continue
            h.id = f'H-{len(hs) + 1:04d}'
            if h.cvss_vector:
                h.con_vector(h.cvss_vector)
            elif h.severidad == 'info':
                h.severidad = h.severidad_herramienta
            hs.append(h)
            por_huella[h.huella] = h
            n += 1
        self._guardar(hs)
        return n, r

    def obtener(self, hid: str) -> Hallazgo:
        for h in self.cargar():
            if h.id == hid:
                return h
        raise KeyError(f'no existe el hallazgo {hid}')

    def actualizar(self, h: Hallazgo) -> None:
        with self._cerrojo():
            self._actualizar(h)

    def _actualizar(self, h: Hallazgo) -> None:
        hs = self.cargar()
        for i, x in enumerate(hs):
            if x.id == h.id:
                h.actualizado = datetime.now(UTC)
                hs[i] = Hallazgo.model_validate(h.model_dump())
                self._guardar(hs)
                return
        raise KeyError(f'no existe el hallazgo {h.id}')
