#!/usr/bin/env python3
"""Falla si el árbol versionado contiene algo con pinta de encargo real fuera de `bench/`
(PLAN §1.9: los datos del cliente nunca van al repo público)."""

from __future__ import annotations

import re
import subprocess
import sys

_AUT = re.compile(r'AUT-\d{8}-[0-9a-f]{6}')
_CARPETAS = {'bitacora', 'evidencia', 'encargos', 'prospectos'}
_ARCHIVOS = {'autorizacion.yml', 'plan.json', 'control.yml'}


def sospechosos(rutas: list[str]) -> list[str]:
    malas = []
    for ruta in rutas:
        partes = ruta.split('/')
        if partes[0] == 'bench':
            continue
        dirs, archivo = partes[:-1], partes[-1]
        if (
            archivo in _ARCHIVOS
            or any(d in _CARPETAS or _AUT.fullmatch(d) for d in dirs)
            or _AUT.fullmatch(archivo)
        ):
            malas.append(ruta)
    return malas


def main() -> int:
    salida = subprocess.run(
        ['git', 'ls-files', '-z'], capture_output=True, text=True, check=True
    ).stdout
    malas = sospechosos([r for r in salida.split('\0') if r])
    if malas:
        print('Rutas con pinta de encargo versionadas fuera de bench/:', file=sys.stderr)
        for r in malas:
            print(f'  {r}', file=sys.stderr)
        return 1
    print('sin_encargos: el árbol versionado está limpio.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
