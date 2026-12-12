"""Matriz de cobertura por control: cumple, falla, no aplica o no verificado, siempre con
motivo. El estado automático sale del plan, de las corridas y de los hallazgos; el juez
de cobertura (agente o persona) lo corrige con `salvoconducto cobertura`, y esa
decisión manda y queda anotada.

Un control sin corrida nunca sale `cumple`: «no lo probamos» no es «está bien».
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from salvoconducto.guardian import Plan
from salvoconducto.hallazgos import Hallazgo

EstadoControl = Literal['cumple', 'falla', 'no_aplica', 'no_verificado']
ESTADOS: tuple[str, ...] = ('cumple', 'falla', 'no_aplica', 'no_verificado')


@dataclass(frozen=True)
class Control:
    id: str
    nombre: str
    tecnicas: tuple[str, ...]
    referencia: str


CONTROLES: tuple[Control, ...] = (
    Control(
        'tls.configuracion', 'Configuración TLS y certificado', ('tls.escaneo',), 'OWASP ASVS V9'
    ),
    Control(
        'web.cabeceras',
        'Cabeceras de seguridad HTTP y cookies',
        ('vuln.dast_pasivo', 'descubrimiento.tecnologias'),
        'OWASP Top 10 A05',
    ),
    Control(
        'web.exposicion',
        'Rutas y archivos sensibles expuestos',
        ('descubrimiento.rutas', 'vuln.plantillas_no_intrusivas'),
        'OWASP Top 10 A01/A05',
    ),
    Control(
        'web.componentes',
        'Componentes con vulnerabilidades conocidas',
        ('vuln.plantillas_no_intrusivas', 'descubrimiento.tecnologias'),
        'OWASP Top 10 A06',
    ),
    Control(
        'web.secretos_cliente',
        'Secretos en el código que recibe el navegador',
        ('secretos.js_publico',),
        'OWASP Top 10 A02/A05',
    ),
    Control(
        'api.lectura',
        'API: lecturas conformes al contrato y sin fugas',
        ('vuln.api_lectura',),
        'OWASP API Top 10 API3/API8',
    ),
    Control(
        'authz.objetos',
        'Autorización por objeto (IDOR/BOLA)',
        ('authz.idor',),
        'OWASP Top 10 A01 · API1',
    ),
    Control(
        'auth.sesion',
        'Autenticación y manejo de sesión',
        ('auth.credenciales',),
        'OWASP Top 10 A07',
    ),
    Control('red.servicios', 'Servicios de red expuestos', ('descubrimiento.puertos',), 'CIS 4.4'),
    Control(
        'dns.takeover',
        'Subdominios reclamables (takeover)',
        ('vuln.takeover',),
        'OWASP WSTG-CONF-10',
    ),
    Control('correo.transporte', 'TLS en los servidores de correo', ('correo.mx_tls',), 'RFC 8461'),
    Control('web.inyeccion', 'Inyección (DAST activo)', ('vuln.dast_activo',), 'OWASP Top 10 A03'),
)


@dataclass
class Fila:
    control: Control
    estado: EstadoControl
    motivo: str
    hallazgos: list[str]
    manual: bool = False


def cargar_decisiones(ruta: Path) -> dict[str, dict]:
    return json.loads(ruta.read_text('utf-8')) if ruta.exists() else {}


def decidir(ruta: Path, control: str, estado: str, motivo: str, autor: str) -> dict:
    if control not in {c.id for c in CONTROLES}:
        raise ValueError(f'control desconocido: {control}')
    if estado not in ESTADOS:
        raise ValueError(f'estado inválido: {estado} ({", ".join(ESTADOS)})')
    if len(motivo.strip()) < 10:
        raise ValueError('el motivo es obligatorio y debe decir por qué')
    d = cargar_decisiones(ruta)
    d[control] = {
        'estado': estado,
        'motivo': motivo.strip(),
        'autor': autor,
        'ts': datetime.now(UTC).isoformat(),
    }
    ruta.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding='utf-8')
    return d[control]


def matriz(
    plan: Plan, corridas: list[dict], hallazgos: list[Hallazgo], decisiones: dict[str, dict]
) -> list[Fila]:
    en_plan = {t for o in plan.objetivos for t in o.tecnicas}
    excluidas = {t: m for o in plan.objetivos for t, m in o.excluidas.items()}
    corridas_ok = {c['tecnica'] for c in corridas if c.get('ok')}
    filas = []
    for c in CONTROLES:
        hs = [h for h in hallazgos if h.tecnica in c.tecnicas and h.estado != 'descartado']
        ids = [h.id for h in hs if h.severidad != 'info']  # el inventario no es un hallazgo
        if (d := decisiones.get(c.id)) is not None:
            filas.append(Fila(c, d['estado'], d['motivo'], ids, manual=True))
            continue
        autorizadas = [t for t in c.tecnicas if t in en_plan]
        corridas = [t for t in autorizadas if t in corridas_ok]
        verificados = [h for h in hs if h.estado == 'verificado' and h.severidad != 'info']
        pendientes = [h for h in hs if h.estado == 'sin_verificar' and h.severidad != 'info']
        if not autorizadas:
            motivo = next(
                (f'{t}: {excluidas[t]}' for t in c.tecnicas if t in excluidas),
                'ninguna técnica del control está autorizada',
            )
            filas.append(Fila(c, 'no_verificado', motivo, ids))
        elif not corridas:
            filas.append(Fila(c, 'no_verificado', 'autorizado, pero no se ejecutó', ids))
        elif verificados:
            filas.append(Fila(c, 'falla', f'{len(verificados)} hallazgo(s) verificado(s)', ids))
        elif pendientes:
            filas.append(
                Fila(c, 'no_verificado', f'{len(pendientes)} hallazgo(s) sin verificar', ids)
            )
        elif faltan := sorted(set(autorizadas) - set(corridas)):
            filas.append(Fila(c, 'no_verificado', f'no se completó: {", ".join(faltan)}', ids))
        else:
            filas.append(Fila(c, 'cumple', 'sin hallazgos en: ' + ', '.join(corridas), ids))
    return filas
