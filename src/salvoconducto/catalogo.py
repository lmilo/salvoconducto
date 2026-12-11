"""Carga del catálogo: técnicas, proveedores y jurisdicciones con sus normas.

En desarrollo lee las carpetas de la raíz del repo; instalado, la copia empaquetada en
`salvoconducto/_datos`. Cualquier YAML inválido aborta la carga: un catálogo a medias
no puede decidir permisos.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import date
from functools import cache
from pathlib import Path

import yaml

from salvoconducto.models import Jurisdiccion, Norma, Proveedor, Tecnica

_PAQUETE = Path(__file__).parent / '_datos'
_REPO = Path(__file__).resolve().parents[2]


def raiz_datos() -> Path:
    if (_REPO / 'tecnicas').is_dir():
        return _REPO
    return _PAQUETE


def _cargar_yaml(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError(f'{path}: se esperaba un mapa YAML')
    return data


@dataclass
class Catalogo:
    tecnicas: dict[str, Tecnica] = field(default_factory=dict)
    proveedores: dict[str, Proveedor] = field(default_factory=dict)
    jurisdicciones: dict[str, Jurisdiccion] = field(default_factory=dict)
    normas: dict[str, Norma] = field(default_factory=dict)
    raiz: Path | None = None

    # ------------------------------------------------------------ técnicas

    def expandir(self, patrones: list[str], incluir_apagadas: bool) -> set[str]:
        """Convierte ids y prefijos ('vuln.*') en ids. Un prefijo nunca abre técnicas con
        estado_defecto 'A': esas solo entran nombradas una por una."""
        out: set[str] = set()
        for p in patrones:
            if p in self.tecnicas:
                out.add(p)
                continue
            if not any(ch in p for ch in '*?['):
                raise KeyError(f'técnica desconocida: {p}')
            for tid, t in self.tecnicas.items():
                if fnmatch.fnmatchcase(tid, p) and (incluir_apagadas or t.estado_defecto != 'A'):
                    out.add(tid)
        return out

    def coincide(self, tecnica_id: str, patrones: list[str]) -> bool:
        return any(fnmatch.fnmatchcase(tecnica_id, p) for p in patrones)

    # ------------------------------------------------------------ proveedores

    def detectar_proveedores(
        self,
        cadena_cname: list[str],
        ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
        ns: list[str] | None = None,
        cabeceras: dict[str, str] | None = None,
        rangos_extra: dict[str, list[str]] | None = None,
    ) -> dict[str, list[str]]:
        """Devuelve {proveedor_id: [evidencias]}. rangos_extra: rangos descargados de los
        JSON oficiales (caché), por proveedor."""
        hallados: dict[str, list[str]] = {}
        for pid, p in self.proveedores.items():
            ev: list[str] = []
            for c in cadena_cname:
                for suf in p.deteccion.cname_sufijos:
                    if c == suf.lstrip('.') or c.endswith('.' + suf.lstrip('.')):
                        ev.append(f'CNAME {c}')
            for n in ns or []:
                for suf in p.deteccion.ns_sufijos:
                    if n.rstrip('.').endswith(suf.lstrip('.')):
                        ev.append(f'NS {n}')
            redes = [*p.deteccion.rangos, *(rangos_extra or {}).get(pid, [])]
            for ip in ips:
                for r in redes:
                    try:
                        if ip in ipaddress.ip_network(r, strict=False):
                            ev.append(f'IP {ip} en {r}')
                            break
                    except (ValueError, TypeError):
                        continue
            for nombre, valor in (cabeceras or {}).items():
                for cab in p.deteccion.cabeceras:
                    if nombre.lower() == cab.nombre.lower() and re.search(cab.patron, valor, re.I):
                        ev.append(f'cabecera {nombre}: {valor}')
            if ev:
                hallados[pid] = sorted(set(ev))
        return hallados

    # ------------------------------------------------------------ vencimientos

    def vencidos(self, hoy: date) -> list[str]:
        """Normas y políticas que superaron su plazo de revisión. El CI falla si hay."""
        out = []
        for n in self.normas.values():
            if (hoy - n.vigencia.ultima_revision).days > n.revisar_cada_dias:
                out.append(f'norma {n.id} (revisada {n.vigencia.ultima_revision})')
        for p in self.proveedores.values():
            if (hoy - p.fecha_verificacion).days > p.revisar_cada_dias:
                out.append(f'proveedor {p.id} (verificado {p.fecha_verificacion})')
        return out

    def normas_de(self, tecnica_id: str, jurisdicciones: list[str]) -> list[Norma]:
        t = self.tecnicas[tecnica_id]
        ids: list[str] = []
        for j in [*jurisdicciones, 'INT']:
            ids.extend(t.normas.get(j, []))
        ids.extend(n.id for n in self.normas.values() if tecnica_id in n.tecnicas)
        vistos: dict[str, Norma] = {}
        for i in ids:
            n = self.normas.get(i)
            if n and (n.jurisdiccion in jurisdicciones or n.jurisdiccion == 'INT'):
                vistos[i] = n
        return list(vistos.values())


def cargar(raiz: Path | None = None) -> Catalogo:
    raiz = raiz or raiz_datos()
    cat = Catalogo(raiz=raiz)
    for p in sorted((raiz / 'tecnicas').glob('*.yaml')):
        t = Tecnica.model_validate(_cargar_yaml(p))
        cat.tecnicas[t.id] = t
    for p in sorted((raiz / 'proveedores').glob('*.yaml')):
        pr = Proveedor.model_validate(_cargar_yaml(p))
        cat.proveedores[pr.id] = pr
    for d in sorted((raiz / 'jurisdicciones').iterdir()):
        jf = d / 'jurisdiccion.yaml'
        if jf.exists():
            j = Jurisdiccion.model_validate(_cargar_yaml(jf))
            cat.jurisdicciones[j.id] = j
        for p in sorted((d / 'normas').glob('*.yaml')):
            n = Norma.model_validate(_cargar_yaml(p))
            cat.normas[n.id] = n
    return cat


@cache
def catalogo() -> Catalogo:
    return cargar()
