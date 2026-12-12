"""Reporte en Markdown: resumen ejecutivo, alcance y método, hallazgos (verificados aparte
de lo que solo afirmó un escáner), matriz de cobertura y cómo verificar la bitácora.

Todo lo que entra ya está enmascarado (hallazgos.json); igual se vuelve a enmascarar al
renderizar, porque el reporte es lo que sale del equipo del auditor.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from salvoconducto import cobertura as cob
from salvoconducto import remediacion as rem
from salvoconducto.activo import leer_corridas
from salvoconducto.catalogo import Catalogo, raiz_datos
from salvoconducto.encargo import Encargo
from salvoconducto.enmascarar import enmascarar
from salvoconducto.guardian import Plan
from salvoconducto.hallazgos import ORDEN_SEVERIDAD, Almacen, Hallazgo
from salvoconducto.models import Autorizacion

NOMBRE_ESTADO = {
    'cumple': 'Cumple',
    'falla': 'Falla',
    'no_aplica': 'No aplica',
    'no_verificado': 'No verificado',
}


def _plantillas() -> Path:
    c = raiz_datos() / 'plantillas' / 'reporte'
    return c if c.is_dir() else Path(__file__).parent / '_datos' / 'plantillas' / 'reporte'


def _orden(h: Hallazgo) -> tuple:
    return (ORDEN_SEVERIDAD.index(h.severidad), -(h.cvss_puntaje or 0), h.id)


def _cabeza_bitacora(carpeta: Path) -> dict:
    archivo = carpeta / 'bitacora.jsonl'
    lineas = (
        [x for x in archivo.read_text('utf-8').splitlines() if x.strip()]
        if archivo.exists()
        else []
    )
    if not lineas:
        return {'seq': None, 'hash': None}
    e = json.loads(lineas[-1])
    return {'seq': e.get('seq'), 'hash': e.get('hash')}


def _fallidas_vigentes(corridas: list[dict]) -> list[dict]:
    """Fallas que ninguna corrida posterior de la misma herramienta y destino reemplazó."""
    ultima: dict[tuple, dict] = {}
    for c in corridas:  # en orden de escritura
        ultima[(c['tecnica'], c.get('herramienta'), c['host'], c.get('puerto'))] = c
    return [c for c in ultima.values() if not c.get('ok')]


def contexto(e: Encargo, a: Autorizacion, plan: Plan, cat: Catalogo) -> dict:
    hs = sorted(Almacen(e.raiz / 'hallazgos.json').cargar(), key=_orden)
    corridas = leer_corridas(e.raiz / 'corridas.jsonl')
    matriz = cob.matriz(plan, corridas, hs, cob.cargar_decisiones(e.raiz / 'cobertura.json'))
    sup_p = e.raiz / 'superficie.json'
    verificados = [h for h in hs if h.estado == 'verificado']
    paquetes = rem.propuesta(matriz, hs)
    return {
        'a': a,
        'plan': plan,
        'cat': cat,
        'generado': datetime.now(UTC),
        'verificados': verificados,
        'sin_verificar': [h for h in hs if h.estado == 'sin_verificar' and h.severidad != 'info'],
        'sospechas': [h for h in hs if h.estado == 'sospecha'],
        'informativos': [h for h in hs if h.estado == 'sin_verificar' and h.severidad == 'info'],
        'descartados': [h for h in hs if h.estado == 'descartado'],
        'conteo': Counter(h.severidad for h in verificados),
        'severidades': ORDEN_SEVERIDAD,
        'matriz': matriz,
        'conteo_cobertura': Counter(f.estado for f in matriz),
        'nombre_estado': NOMBRE_ESTADO,
        'corridas': corridas,
        'tecnicas_corridas': sorted({c['tecnica'] for c in corridas if c.get('ok')}),
        'fallidas': _fallidas_vigentes(corridas),
        'superficie': json.loads(sup_p.read_text('utf-8')) if sup_p.exists() else {},
        'bitacora': _cabeza_bitacora(e.bitacora),
        'paquetes': paquetes,
        'veredicto': rem.veredicto(paquetes, matriz),
        'horas_total': (
            sum(p.horas[0] for p in paquetes),
            sum(p.horas[1] for p in paquetes),
        ),
    }


def renderizar(e: Encargo, a: Autorizacion, plan: Plan, cat: Catalogo) -> str:
    env = Environment(
        loader=FileSystemLoader(str(_plantillas())),
        undefined=StrictUndefined,
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters['celda'] = lambda s: str(s or '').replace('|', '\\|').replace('\n', ' ')
    texto = env.get_template(f'reporte.{plan.idioma}.md.j2').render(**contexto(e, a, plan, cat))
    return enmascarar(texto)
