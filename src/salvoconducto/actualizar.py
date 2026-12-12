"""`salvoconducto actualizar --normas`: baja cada fuente oficial de las normas, la compara
contra una huella guardada y abre un informe de diferencias para que lo revise una persona.

Nunca edita las normas ni decide por su cuenta: solo avisa. Marca tres cosas por fuente:
cambió / igual / no se pudo leer; si la URL redirige a OTRO dominio (no se sigue); y si el
`ingrediente_autorizacion.literal` de la norma ya no aparece en el texto nuevo (la ley pudo
reescribir el elemento de autorización en el que se apoya el motor).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from salvoconducto import http_fijo, red
from salvoconducto.catalogo import Catalogo

_TAGS = re.compile(r'<[^>]+>')
_ESPACIOS = re.compile(r'\s+')


def normalizar(cuerpo: bytes) -> str:
    """Texto comparable: sin etiquetas HTML, con los espacios colapsados. Conserva
    mayúsculas y puntuación para poder buscar el literal de la ley."""
    texto = cuerpo.decode('utf-8', 'replace')
    texto = _TAGS.sub(' ', texto)
    return _ESPACIOS.sub(' ', texto).strip()


def huella(texto: str) -> str:
    return hashlib.sha256(texto.encode('utf-8')).hexdigest()


@dataclass
class Descarga:
    ok: bool
    texto: str = ''
    motivo: str = ''  # cuando ok es False
    redirige_fuera: str | None = None


def descargar(url: str, resolver: red.Resolver = red.resolver_dns) -> Descarga:
    """Baja una URL fijando la IP y SIN seguir redirecciones a otro dominio registrable.
    Una redirección dentro del mismo dominio se sigue una vez."""
    from urllib.parse import urlsplit

    vistos: set[str] = set()
    actual = url
    for _ in range(3):
        u = urlsplit(actual)
        if u.scheme not in ('http', 'https') or not u.hostname:
            return Descarga(False, motivo=f'URL inválida: {actual}')
        if actual in vistos:
            return Descarga(False, motivo='redirección en bucle')
        vistos.add(actual)
        res = resolver(u.hostname)
        ip = next((str(i) for i in res.ips if red.ip_global(i)), None)
        if ip is None:
            return Descarga(
                False, motivo=f'no resuelve a IP pública: {u.hostname} ({res.error or ""})'
            )
        ruta = u.path + (f'?{u.query}' if u.query else '')
        try:
            r = http_fijo.obtener(u.hostname, ip, ruta or '/', u.scheme, u.port)
        except Exception as e:  # noqa: BLE001 — error de red se informa, no se oculta
            return Descarga(False, motivo=f'{type(e).__name__}: {e}')
        if r.redireccion is None:
            if r.estado != 200:
                return Descarga(False, motivo=f'estado {r.estado}')
            return Descarga(True, texto=normalizar(r.cuerpo))
        destino = urlsplit(
            r.redireccion if '://' in r.redireccion else f'{u.scheme}://{u.hostname}{r.redireccion}'
        )
        if red.dominio_registrable(destino.hostname or '') != red.dominio_registrable(u.hostname):
            return Descarga(False, redirige_fuera=r.redireccion, motivo='redirige a otro dominio')
        actual = destino.geturl()
    return Descarga(False, motivo='demasiadas redirecciones')


# ---------------------------------------------------------------- revisión


@dataclass
class Fuente:
    url: str
    estado: str  # igual | cambió | nueva | no_leida | redirige_fuera
    detalle: str = ''


@dataclass
class ResultadoNorma:
    norma_id: str
    jurisdiccion: str
    fuentes: list[Fuente] = field(default_factory=list)
    literal_presente: bool | None = None  # None si no se pudo leer ninguna fuente
    literal: str | None = None


def revisar(
    cat: Catalogo,
    huellas: dict[str, str],
    bajar: Callable[[str], Descarga] = descargar,
) -> list[ResultadoNorma]:
    """`huellas`: {url: sha256 guardado}. No modifica nada."""
    out: list[ResultadoNorma] = []
    for n in sorted(cat.normas.values(), key=lambda x: x.id):
        rn = ResultadoNorma(n.id, n.jurisdiccion)
        lit = n.ingrediente_autorizacion.literal
        rn.literal = lit
        textos: list[str] = []
        for f in n.fuentes:
            d = bajar(f.url)
            if d.redirige_fuera:
                rn.fuentes.append(Fuente(f.url, 'redirige_fuera', d.redirige_fuera))
            elif not d.ok:
                rn.fuentes.append(Fuente(f.url, 'no_leida', d.motivo))
            else:
                textos.append(d.texto)
                h = huella(d.texto)
                previo = huellas.get(f.url)
                if previo is None:
                    rn.fuentes.append(Fuente(f.url, 'nueva', h))
                elif previo == h:
                    rn.fuentes.append(Fuente(f.url, 'igual'))
                else:
                    rn.fuentes.append(Fuente(f.url, 'cambió', f'{previo[:8]} → {h[:8]}'))
        if lit and textos:
            # El literal puede partirse con «...»: se exigen todos los fragmentos.
            frags = [p.strip() for p in lit.split('...') if p.strip()]
            rn.literal_presente = any(all(fr in t for fr in frags) for t in textos)
        out.append(rn)
    return out


def huellas_actuales(cat: Catalogo, bajar: Callable[[str], Descarga] = descargar) -> dict[str, str]:
    """Recalcula las huellas de todas las fuentes legibles, para guardar un baseline nuevo
    (lo aprueba una persona corriendo --guardar)."""
    hs: dict[str, str] = {}
    for n in cat.normas.values():
        for f in n.fuentes:
            d = bajar(f.url)
            if d.ok:
                hs[f.url] = huella(d.texto)
    return hs


def ruta_huellas(raiz: Path) -> Path:
    return raiz / 'datos' / 'huellas-normas.json'


def cargar_huellas(raiz: Path) -> dict[str, str]:
    p = ruta_huellas(raiz)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding='utf-8'))


def guardar_huellas(raiz: Path, hs: dict[str, str]) -> Path:
    p = ruta_huellas(raiz)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        json.dumps(hs, indent=1, sort_keys=True, ensure_ascii=False) + '\n', encoding='utf-8'
    )
    return p


# ---------------------------------------------------------------- informe


_ICONO = {
    'igual': '=',
    'cambió': '≠',
    'nueva': '+',
    'no_leida': '?',
    'redirige_fuera': '↪',
}


def informe_md(resultados: list[ResultadoNorma], ahora: datetime | None = None) -> str:
    ahora = ahora or datetime.now(UTC)
    cambios = [r for r in resultados if any(f.estado in ('cambió', 'nueva') for f in r.fuentes)]
    alertas_literal = [r for r in resultados if r.literal_presente is False]
    problemas = [
        r for r in resultados if any(f.estado in ('no_leida', 'redirige_fuera') for f in r.fuentes)
    ]
    out = [
        f'# Revisión de normas — {ahora:%Y-%m-%d %H:%M UTC}',
        '',
        'Informe para revisión humana. **No** modifica ninguna norma.',
        '',
        f'- Normas revisadas: {len(resultados)}',
        f'- Con cambios o fuentes nuevas: {len(cambios)}',
        f'- Con el literal de autorización ausente: {len(alertas_literal)}',
        f'- Con fuentes ilegibles o que redirigen fuera: {len(problemas)}',
        '',
    ]
    if alertas_literal:
        out += ['## ⚠ Literal de autorización ausente', '']
        for r in alertas_literal:
            out.append(
                f'- **{r.norma_id}** ({r.jurisdiccion}): no se encontró «{r.literal}» en el texto actual. Revisar si la ley reescribió el elemento de autorización.'
            )
        out.append('')
    if cambios:
        out += ['## Cambios y fuentes nuevas', '']
        for r in cambios:
            for f in r.fuentes:
                if f.estado in ('cambió', 'nueva'):
                    out.append(
                        f'- `{_ICONO[f.estado]}` **{r.norma_id}** — {f.url} ({f.estado}{": " + f.detalle if f.detalle else ""})'
                    )
        out.append('')
    if problemas:
        out += ['## Fuentes ilegibles o que redirigen fuera', '']
        for r in problemas:
            for f in r.fuentes:
                if f.estado in ('no_leida', 'redirige_fuera'):
                    out.append(f'- `{_ICONO[f.estado]}` **{r.norma_id}** — {f.url} ({f.detalle})')
        out.append('')
    if not (cambios or alertas_literal or problemas):
        out.append('Todo igual a la última huella guardada. Nada que revisar.')
        out.append('')
    return '\n'.join(out)
