"""Primer contacto y aviso gratuito: plantillas + un linter DETERMINISTA que tiene la
última palabra sobre lo que redacte el agente o el usuario.

Reglas (investigación legal §7.4; art. 244 C. P., 18 U.S.C. §875(d), Justice Manual
9-48.000): la falla se avisa gratis y aparte de la oferta; nada de plazos atados a pago,
de amenazas de publicar o de avisar a terceros; nada de detalles explotables; siempre la
salida («si no les interesa, no volvemos a escribir») y la constancia de que no hubo
pruebas activas. La herramienta nunca envía: el usuario copia y envía a mano.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from salvoconducto.catalogo import raiz_datos


@dataclass
class Falta:
    regla: str
    fragmento: str
    gravedad: str = 'error'


_I = re.I | re.U

# Prohibido en cualquier mensaje.
_SIEMPRE = [
    (
        'plazo_condicionado',
        re.compile(
            r'\b(si no|a menos que|unless|if (you|we) (do not|don\'t))\b[^.]{0,80}\b(\d+\s*(d[ií]as?|horas?|days?|hours?)|plazo|deadline)',
            _I,
        ),
    ),
    (
        'plazo_condicionado',
        re.compile(
            r'\b(tienen|cuentan con|have)\s+\d+\s*(d[ií]as?|horas?|days?|hours?)\s+(para|to)\b', _I
        ),
    ),
    (
        'amenaza_publicar',
        re.compile(
            r'\b(publicar|publicaremos|divulgar|divulgaremos|hacer p[uú]blic|prensa|medios de comunicaci|redes sociales|'
            r'publish|go public|disclose (it )?publicly|press|media)\b',
            _I,
        ),
    ),
    (
        'amenaza_terceros',
        re.compile(
            r'\b(avisar|informar|notificar|reportar)\w*\s+(a\s+)?(sus\s+clientes|la\s+SIC|superintendencia|autoridad|fiscal[ií]a|polic[ií]a|'
            r'reguladores?)|\b(notify|tell|inform)\s+(your\s+customers|the\s+regulator|authorities|police)',
            _I,
        ),
    ),
    (
        'pago_por_detalles',
        re.compile(
            r'\b(a cambio de|para (revelar|compartir|entregar) (los )?detalles|in exchange for|before (we|I) (share|reveal))\b',
            _I,
        ),
    ),
    ('detalle_explotable', re.compile(r'https?://\S+/\S+', _I)),
    ('detalle_explotable', re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')),
    ('detalle_explotable', re.compile(r'\bCVE-\d{4}-\d{4,}\b', _I)),
    (
        'detalle_explotable',
        re.compile(
            r'\b(payload|exploit|inyecci[oó]n sql|sql injection|xss|rce|contrase[nñ]a|password|token|api key|credencial|/\.env|/\.git)\b',
            _I,
        ),
    ),
]
# Prohibido en el aviso gratuito: ni oferta ni dinero.
_SOLO_AVISO = [
    (
        'oferta_en_aviso',
        re.compile(
            r'\b(cotizaci[oó]n|propuesta|precio|tarifa|honorarios|contrat(ar|o|en)|nuestros servicios|ofrecemos|ofrecerles|auditor[ií]a|USD|COP|\$\s*\d|'
            r'quote|pricing|fee|hire|our services|invoice)\b',
            _I,
        ),
    ),
]
_EXIGIDAS_CONTACTO = [
    (
        'falta_salida',
        re.compile(
            r'(no (les )?volveremos a escribir|no volvemos a escribir|we will not (contact|write)|won\'t contact you again)',
            _I,
        ),
    ),
    (
        'falta_constancia_pasiva',
        re.compile(
            r'(no (hemos|hicimos) (hecho|realizado)? ?(ninguna )?prueba|no active test|have not (run|performed) any)',
            _I,
        ),
    ),
]


def revisar(texto: str, tipo: str) -> list[Falta]:
    """tipo: 'contacto' | 'aviso'. Lista vacía = se puede enviar."""
    faltas = []
    reglas = _SIEMPRE + (_SOLO_AVISO if tipo == 'aviso' else [])
    for nombre, rx in reglas:
        for m in rx.finditer(texto):
            faltas.append(Falta(nombre, m.group(0)[:80]))
    if tipo == 'contacto':
        for nombre, rx in _EXIGIDAS_CONTACTO:
            if not rx.search(texto):
                faltas.append(Falta(nombre, ''))
    return faltas


def renderizar(plantilla: str, idioma: str, **variables) -> str:
    carpeta = raiz_datos() / 'plantillas' / 'contacto'
    if not carpeta.is_dir():
        carpeta = Path(__file__).parent / '_datos' / 'plantillas' / 'contacto'
    env = Environment(
        loader=FileSystemLoader(str(carpeta)), undefined=StrictUndefined, autoescape=False
    )
    return env.get_template(f'{plantilla}.{idioma}.md.j2').render(**variables)
