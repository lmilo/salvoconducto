"""Genera simbolo.svg, logotipo.svg y logotipo-una-tinta.svg con contornos de Newsreader."""

import math
import sys
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

src = Path(sys.argv[1])  # carpeta con las .ttf variables de github.com/google/fonts
out = Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
TINTA = '#1F3A5F'
NEGRO = '#1B1D21'


def fuente(wght, opsz):
    f = TTFont(src / 'newsreader_Newsreader[opsz,wght].ttf')
    return instantiateVariableFont(f, {'wght': wght, 'opsz': opsz}, updateFontNames=False)


def texto(f, cadena, tam, x0, base, tracking=0.0):
    """Devuelve (path d, ancho) del texto con origen en (x0, base)."""
    upm = f['head'].unitsPerEm
    esc = tam / upm
    gs = f.getGlyphSet()
    cmap = f.getBestCmap()
    hmtx = f['hmtx']
    partes = []
    x = x0
    for ch in cadena:
        g = cmap[ord(ch)]
        pen = SVGPathPen(gs, ntos=lambda v: f'{v:.2f}'.rstrip('0').rstrip('.'))
        tp = TransformPen(pen, (esc, 0, 0, -esc, x, base))
        gs[g].draw(tp)
        partes.append(pen.getCommands())
        x += hmtx[g][0] * esc + tracking * tam
    return ' '.join(partes), x - x0 - tracking * tam


def caja(f, ch, tam):
    from fontTools.pens.boundsPen import BoundsPen

    gs = f.getGlyphSet()
    g = f.getBestCmap()[ord(ch)]
    bp = BoundsPen(gs)
    gs[g].draw(bp)
    xmin, ymin, xmax, ymax = bp.bounds
    e = tam / f['head'].unitsPerEm
    return xmin * e, ymin * e, xmax * e, ymax * e


def circulo(cx, cy, r, horario=True):
    s = 1 if horario else 0
    return (
        f'M{cx - r:.3f} {cy:.3f}a{r:.3f} {r:.3f} 0 1 {s} {2 * r:.3f} 0'
        f'a{r:.3f} {r:.3f} 0 1 {s} {-2 * r:.3f} 0Z'
    )


def roseta(cx, cy, r_ext, r_int, dientes):
    pts = []
    for i in range(dientes * 2):
        a = math.pi * i / dientes - math.pi / 2
        r = r_ext if i % 2 == 0 else r_int
        pts.append(f'{cx + r * math.cos(a):.3f} {cy + r * math.sin(a):.3f}')
    return 'M' + 'L'.join(pts) + 'Z'


def simbolo_d(cx=32, cy=32):
    fs = fuente(700, 72)
    tam = 40
    x0, y0, x1, y1 = caja(fs, 's', tam)
    ancho, alto = x1 - x0, y1 - y0
    # el ojo lee el centro óptico un poco por encima del geométrico
    ox = cx - ancho / 2 - x0
    base = cy + alto / 2 + y0 - 0.6
    s_d, _ = texto(fs, 's', tam, ox, base)
    anillo = roseta(cx, cy, 31.8, 30.3, 56) + ' ' + circulo(cx, cy, 27.6, False)
    filete = circulo(cx, cy, 25.5) + ' ' + circulo(cx, cy, 24.5, False)
    return anillo, filete, s_d


anillo, filete, s_d = simbolo_d()


def svg_simbolo(color):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" '
        'aria-label="salvoconducto">'
        f'<g fill="{color}" fill-rule="evenodd"><path d="{anillo}"/><path d="{filete}"/>'
        f'<path d="{s_d}"/></g></svg>\n'
    )


(out / 'simbolo.svg').write_text(svg_simbolo(TINTA))
(out / 'simbolo-una-tinta.svg').write_text(svg_simbolo('#000'))

# Logotipo: símbolo + wordmark. El símbolo mide 1,9 alturas de x del wordmark.
fw = fuente(560, 48)
tam = 40
_, _, _, xh = caja(fw, 'x', tam)
lado = 64 * (xh * 2.35) / 64
esc = lado / 64
gap = lado * 0.32
alto = lado
base = alto / 2 + xh / 2
palabra, ancho = texto(fw, 'salvoconducto', tam, lado + gap, base, tracking=0.004)
_, ymin_p, _, _ = caja(fw, 'p', tam)
W = lado + gap + ancho
H = alto


def svg_logo(c_simbolo, c_palabra):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W:.2f} {H:.2f}" role="img" '
        'aria-label="salvoconducto">'
        f'<g fill="{c_simbolo}" fill-rule="evenodd" transform="scale({esc:.5f})">'
        f'<path d="{anillo}"/><path d="{filete}"/><path d="{s_d}"/></g>'
        f'<path fill="{c_palabra}" d="{palabra}"/></svg>\n'
    )


(out / 'logotipo.svg').write_text(svg_logo(TINTA, NEGRO))
(out / 'logotipo-una-tinta.svg').write_text(svg_logo('#000', '#000'))
print('logotipo', round(W, 1), 'x', round(H, 1))
