"""Adaptadores de herramientas: cada técnica del catálogo se ejecuta con una herramienta
en una imagen fijada, con argumentos que arma ESTE código (nunca el agente) y con el
ritmo del plan inyectado. Todas corren detrás de la compuerta."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

from salvoconducto.compuerta import PROXY


@dataclass(frozen=True)
class Adaptador:
    tecnica: str
    herramienta: str
    imagen: str
    directo: bool
    argv: Callable[[str, int, str, float], list[str]]  # (host, puerto, esquema, rps) -> argv
    parsear: Callable[[str], list[dict]]


def esquema_de(puerto: int) -> str:
    return 'https' if puerto in (443, 8443) else 'http'


def _jsonl(salida: str) -> list[dict]:
    out = []
    for linea in salida.splitlines():
        linea = linea.strip()
        if linea.startswith('{'):
            try:
                out.append(json.loads(linea))
            except json.JSONDecodeError:
                continue
    return out


HTTPX = Adaptador(
    tecnica='descubrimiento.tecnologias',
    herramienta='httpx',
    imagen='salvoconducto/httpx:1.13.1',
    directo=False,
    argv=lambda host, puerto, esquema, rps: [
        '-u',
        f'{esquema}://{host}:{puerto}',
        '-http-proxy',
        PROXY,
        '-json',
        '-sc',
        '-title',
        '-server',
        '-td',
        '-ip',
        '-rl',
        str(max(1, int(rps))),
        '-t',
        '1',
        '-timeout',
        '10',
        '-nfs',
    ],
    parsear=_jsonl,
)

ADAPTADORES: dict[str, list[Adaptador]] = {HTTPX.tecnica: [HTTPX]}
