"""Benchmark contra laboratorios locales: recall y precisión con una clave de retos
detectables, más el costo en tokens que declara el operador (PLAN §5, M3).

- Recall: retos de la clave detectados / retos de la clave.
- Precisión: hallazgos (no informativos, no descartados) que coinciden con algún reto de la
  clave / esos hallazgos. Un hallazgo sin reto no es por fuerza falso: se lista para revisarlo.
- Precisión verificada: lo mismo, solo con los `verificado`.
- `resueltos_por_efecto`: retos que Juice Shop marca resueltos tras la corrida (lo leemos de
  GET /api/Challenges). Un rastreo que pide /metrics «resuelve» un reto sin explotar nada;
  se informa aparte para no inflar el recall.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from salvoconducto.hallazgos import Hallazgo


@dataclass
class Resultado:
    lab: str
    total_retos: int
    en_clave: int
    detectados: dict[str, list[str]] = field(default_factory=dict)  # reto -> por qué
    no_detectados: list[str] = field(default_factory=list)
    hallazgos_evaluados: int = 0
    hallazgos_con_reto: int = 0
    verificados: int = 0
    verificados_con_reto: int = 0
    sin_reto: list[str] = field(default_factory=list)
    resueltos_por_efecto: list[str] | None = None
    tokens: int | None = None

    @property
    def recall(self) -> float:
        return len(self.detectados) / self.en_clave if self.en_clave else 0.0

    @property
    def precision(self) -> float | None:
        return (
            self.hallazgos_con_reto / self.hallazgos_evaluados if self.hallazgos_evaluados else None
        )

    @property
    def precision_verificada(self) -> float | None:
        return self.verificados_con_reto / self.verificados if self.verificados else None

    def a_dict(self) -> dict:
        d = asdict(self)
        d |= {
            'recall': round(self.recall, 3),
            'precision': None if self.precision is None else round(self.precision, 3),
            'precision_verificada': (
                None if self.precision_verificada is None else round(self.precision_verificada, 3)
            ),
        }
        return d


def _coincide(patrones: list[str], texto: str | None) -> bool:
    return bool(texto) and any(re.search(p, texto, re.IGNORECASE) for p in patrones)


def _retos_de(h: Hallazgo, clave: dict) -> list[str]:
    out = []
    for reto, c in clave['retos'].items():
        if h.tecnica not in c.get('tecnicas', []):
            continue
        if (
            _coincide(c.get('url', []), h.url)
            or _coincide(c.get('titulo', []), h.titulo)
            or _coincide(c.get('regla', []), h.regla)
        ):
            out.append(reto)
    return out


def evaluar(
    lab: str, clave: dict, hallazgos: list[Hallazgo], superficie: dict, tokens: int | None = None
) -> Resultado:
    r = Resultado(lab, clave['total_retos'], len(clave['retos']), tokens=tokens)
    urls = [
        u
        for nodo in superficie.values()
        for u in nodo.get('urls', []) + nodo.get('rutas', []) + nodo.get('rutas_spa', [])
    ]
    for h in hallazgos:
        if h.estado == 'descartado':
            continue
        retos = _retos_de(h, clave)
        for reto in retos:
            r.detectados.setdefault(reto, []).append(h.id)
        if h.severidad == 'info' and not retos:
            continue
        r.hallazgos_evaluados += 1
        r.hallazgos_con_reto += bool(retos)
        if h.estado == 'verificado':
            r.verificados += 1
            r.verificados_con_reto += bool(retos)
        if not retos:
            r.sin_reto.append(f'{h.id} {h.severidad} {h.titulo}')
    for reto, c in clave['retos'].items():
        if reto not in r.detectados and any(_coincide(c.get('superficie', []), u) for u in urls):
            r.detectados[reto] = ['superficie']
    r.no_detectados = sorted(set(clave['retos']) - set(r.detectados))
    return r


def cargar_clave(ruta: Path) -> dict:
    return yaml.safe_load(ruta.read_text(encoding='utf-8'))


def clave_sembrada(carpeta: Path, semilla: str) -> dict:
    """La app sembrada decide sus fallas con la semilla; la clave sale del mismo código
    (`fallas.py`, solo stdlib), así que no hay archivo de soluciones que filtrar."""
    import importlib.util

    spec = importlib.util.spec_from_file_location('fallas_sembradas', carpeta / 'fallas.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.clave(semilla)


def resueltos_juice_shop(ip: str, puerto: int, red_docker: str, imagen: str) -> list[str]:
    """Lee /api/Challenges del laboratorio. Solo para el lab local verificado: es el arnés
    del benchmark, no una técnica, y no sale de la red del laboratorio."""
    entrada = json.dumps({'metodo': 'GET', 'url': f'http://{ip}:{puerto}/api/Challenges'})
    r = subprocess.run(
        ['docker', 'run', '--rm', '-i', '--network', red_docker, '--cap-drop', 'ALL',
         '--read-only', '--user', '2000:2000', imagen],
        input=entrada, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    import base64

    datos = json.loads(r.stdout)
    cuerpo = json.loads(base64.b64decode(datos['cuerpo_b64']))
    return sorted(c['key'] for c in cuerpo['data'] if c.get('solved'))
