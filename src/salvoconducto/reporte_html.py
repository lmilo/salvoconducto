"""Reporte en HTML autocontenido y su PDF (WeasyPrint, extra opcional `pdf`).

Mismas secciones que el Markdown (`reporte.contexto` tal cual) más la portada, el índice y
el sello de integridad. Un solo archivo: fuentes, estilos, SVG y JS van en línea, nada se
pide a la red. El PDF sale del mismo HTML con el CSS de impresión.

Orden de armado, y por qué: se renderiza la plantilla con marcadores, se enmascara, y solo
después se incrustan los recursos estáticos (fuentes en base64, SVG, CSS, JS). Las reglas
de enmascarado no distinguen un secreto de un trozo de base64 o de las coordenadas de un
trazo, así que nunca deben ver esos recursos; los datos del encargo sí pasan todos por ahí.
"""

from __future__ import annotations

import base64
import re
import secrets
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markupsafe import Markup

from salvoconducto import __version__
from salvoconducto import reporte as rep
from salvoconducto.catalogo import Catalogo
from salvoconducto.encargo import Encargo
from salvoconducto.enmascarar import enmascarar
from salvoconducto.guardian import Plan
from salvoconducto.hallazgos import ORDEN_SEVERIDAD
from salvoconducto.models import Autorizacion

PAPELES = ('Letter', 'A4')
LOGO_MAX_BYTES = 512 * 1024
_LOGO_TIPOS = {'.svg': 'image/svg+xml', '.png': 'image/png'}

NOMBRE_SEVERIDAD = {
    'critica': 'Crítica',
    'alta': 'Alta',
    'media': 'Media',
    'baja': 'Baja',
    'info': 'Informativa',
}

# (familia CSS, peso, estilo, archivo en plantillas/reporte/fuentes)
FUENTES = (
    ('Newsreader', 400, 'normal', 'Newsreader-Texto-Regular.woff2'),
    ('Newsreader', 600, 'normal', 'Newsreader-Texto-SemiBold.woff2'),
    ('Newsreader', 400, 'italic', 'Newsreader-Texto-Italic.woff2'),
    ('Newsreader Titular', 500, 'normal', 'Newsreader-Titular-Medium.woff2'),
    ('Public Sans', 400, 'normal', 'PublicSans-Regular.woff2'),
    ('Public Sans', 600, 'normal', 'PublicSans-SemiBold.woff2'),
    ('JetBrains Mono', 400, 'normal', 'JetBrainsMono-Regular.woff2'),
)

_MESES = ('ene', 'feb', 'mar', 'abr', 'may', 'jun', 'jul', 'ago', 'sep', 'oct', 'nov', 'dic')
_MARCAS = (
    'FAVICON',
    'FUENTES',
    'ESTILOS',
    'JS',
    'LOGOTIPO',
    'SIMBOLO',
    'SELLO_SECO',
    'LOGO_AUDITOR',
)


class LogoInvalido(ValueError):
    pass


def weasyprint_disponible() -> bool:
    try:
        import weasyprint  # noqa: F401
    except (ImportError, OSError):  # OSError: falta pango en el sistema
        return False
    return True


AVISO_PDF = (
    'Para el PDF falta WeasyPrint: instálalo con `uv sync --extra pdf` '
    "(o `pip install 'salvoconducto[pdf]'`). El HTML funciona sin él."
)


# ---------------------------------------------------------------- filtros y ayudas


def _bloques(valor: str | None, n: int = 8) -> Markup:
    """Hash legible por bloques que se copia de corrido: el espacio es margen, no texto."""
    v = str(valor or '')
    trozos = [v[i : i + n] for i in range(0, len(v), n)]
    return Markup('').join(Markup('<span class="b">{}</span>').format(t) for t in trozos)


def _fecha(dt: datetime, zona: str = 'UTC') -> str:
    try:
        tz = ZoneInfo(zona)
    except (ZoneInfoNotFoundError, ValueError):
        tz = ZoneInfo('UTC')
    d = dt.astimezone(tz) if dt.tzinfo else dt
    return f'{d.day} {_MESES[d.month - 1]} {d.year}, {d:%H:%M}'


def _numero(v: float) -> str:
    return f'{v:g}'.replace('.', ',')


def _recursos() -> Path:
    return rep._plantillas()


def _svg(nombre: str) -> str:
    texto = (_recursos() / 'recursos' / nombre).read_text('utf-8')
    return re.sub(r'<\?xml[^>]*>\s*', '', texto).strip()


def _logo_auditor(ruta: Path) -> str:
    """Data URI del logo del consultor. Va en un <img>: ni sus scripts ni sus referencias
    externas se ejecutan, y el PDF se arma con un buscador de URL que niega la red."""
    tipo = _LOGO_TIPOS.get(ruta.suffix.lower())
    if tipo is None:
        raise LogoInvalido('el logo del auditor debe ser .svg o .png')
    if not ruta.is_file():
        raise LogoInvalido(f'no existe {ruta}')
    datos = ruta.read_bytes()
    if len(datos) > LOGO_MAX_BYTES:
        raise LogoInvalido(f'el logo pesa más de {LOGO_MAX_BYTES // 1024} KB')
    if tipo == 'image/png' and not datos.startswith(b'\x89PNG\r\n\x1a\n'):
        raise LogoInvalido('el archivo no es un PNG')
    if tipo == 'image/svg+xml' and b'<svg' not in datos[:4096]:
        raise LogoInvalido('el archivo no es un SVG')
    return f'data:{tipo};base64,{base64.b64encode(datos).decode("ascii")}'


def _fuentes_css() -> str:
    reglas = []
    for familia, peso, estilo, archivo in FUENTES:
        datos = (_recursos() / 'fuentes' / archivo).read_bytes()
        b64 = base64.b64encode(datos).decode('ascii')
        reglas.append(
            f"@font-face{{font-family:'{familia}';font-weight:{peso};font-style:{estilo};"
            f"font-display:swap;src:url(data:font/woff2;base64,{b64}) format('woff2')}}"
        )
    return '\n'.join(reglas)


def contexto_html(
    e: Encargo, a: Autorizacion, plan: Plan, cat: Catalogo, logo_auditor: bool = False
) -> dict:
    """`reporte.contexto` sin tocar, más lo que solo usa el HTML."""
    ctx = rep.contexto(e, a, plan, cat)
    filtrables = ctx['verificados'] + ctx['sin_verificar']
    conteo_filtro = {s: sum(1 for h in filtrables if h.severidad == s) for s in ORDEN_SEVERIDAD}
    jur = []
    for c in plan.jurisdicciones:
        j = cat.jurisdicciones.get(c)
        jur.append(f'{j.nombre.get("es", c)} ({c})' if j else c)
    return ctx | {
        'nombre_sev': NOMBRE_SEVERIDAD,
        'conteo_filtro': conteo_filtro,
        'severidades_presentes': [s for s in ORDEN_SEVERIDAD if conteo_filtro[s]],
        'jurisdicciones_txt': ', '.join(jur) or '—',
        'logo_auditor': logo_auditor,
        'version': __version__,
        'fecha': _fecha,
    }


def _entorno() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(_recursos())),
        undefined=StrictUndefined,
        autoescape=select_autoescape(['html', 'j2'], default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters['bloques'] = _bloques
    env.filters['numero'] = _numero
    return env


def renderizar_html(
    e: Encargo,
    a: Autorizacion,
    plan: Plan,
    cat: Catalogo,
    logo_auditor: Path | None = None,
) -> str:
    logo_uri = _logo_auditor(logo_auditor) if logo_auditor else None
    # Marcadores con un nonce por render: un dato del encargo no puede imitarlos.
    nonce = secrets.token_hex(6)
    marcas = {m: f'__SC{nonce}_{m}__' for m in _MARCAS}
    plantilla = _entorno().get_template(f'reporte.{plan.idioma}.html.j2')
    ctx = contexto_html(e, a, plan, cat, logo_auditor=logo_uri is not None)
    html = enmascarar(plantilla.render(**ctx, R=marcas))

    simbolo = _svg('simbolo.svg')
    # Tono sobre tono explícito: el SVG en línea de WeasyPrint no hereda `color`.
    seco = simbolo.replace('#1F3A5F', '#EDE9E0').replace(' role="img"', '')
    seco = seco.replace(' aria-label="salvoconducto"', ' aria-hidden="true" focusable="false"')
    decorativo = simbolo.replace(' role="img"', ' aria-hidden="true" focusable="false"')
    decorativo = decorativo.replace(' aria-label="salvoconducto"', '')
    recursos = {
        'FAVICON': 'data:image/svg+xml;base64,' + base64.b64encode(simbolo.encode()).decode(),
        'FUENTES': _fuentes_css(),
        'ESTILOS': (_recursos() / 'html' / 'estilos.css').read_text('utf-8'),
        'JS': (_recursos() / 'html' / 'interaccion.js').read_text('utf-8'),
        'LOGOTIPO': _svg('logotipo.svg'),
        'SIMBOLO': decorativo,
        'SELLO_SECO': seco,
        'LOGO_AUDITOR': logo_uri or '',
    }
    for nombre, marca in marcas.items():
        html = html.replace(marca, recursos[nombre])
    return html


def con_papel(html: str, papel: str) -> str:
    """El HTML sale en Carta; para A4 basta cambiar el tamaño de @page."""
    if papel not in PAPELES:
        raise ValueError(f'papel debe ser uno de {", ".join(PAPELES)}')
    if papel == 'Letter':
        return html
    return html.replace('size: letter /*papel*/', f'size: {papel} /*papel*/', 1)


def documento(html: str, papel: str = 'Letter'):
    """Pagina el HTML con WeasyPrint. No sale a la red: solo se aceptan URL `data:`."""
    html = con_papel(html, papel)
    import weasyprint
    from weasyprint.urls import URLFetcher

    sin_red = URLFetcher(allowed_protocols={'data'})
    return weasyprint.HTML(string=html, url_fetcher=sin_red).render()


def pdf(html: str, destino: Path, papel: str = 'Letter') -> Path:
    documento(html, papel).write_pdf(destino)
    return destino
