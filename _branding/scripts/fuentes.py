"""Instancia las variables de google/fonts y las recorta a latín en woff2."""

import sys
import tempfile
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

src = Path(sys.argv[1])  # carpeta con las .ttf variables de github.com/google/fonts
out = Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
UNI = (
    'U+0000-00FF,U+0131,U+0152-0153,U+02C6,U+02DA,U+02DC,U+2000-206F,U+20AC,U+2122,'
    'U+2190-2193,U+2212,U+2215,U+25A0-25A1'
)
TRABAJO = [
    ('newsreader_Newsreader[opsz,wght].ttf', {'wght': 400, 'opsz': 14}, 'Newsreader-Texto-Regular'),
    (
        'newsreader_Newsreader[opsz,wght].ttf',
        {'wght': 600, 'opsz': 14},
        'Newsreader-Texto-SemiBold',
    ),
    (
        'newsreader_Newsreader-Italic[opsz,wght].ttf',
        {'wght': 400, 'opsz': 14},
        'Newsreader-Texto-Italic',
    ),
    (
        'newsreader_Newsreader[opsz,wght].ttf',
        {'wght': 500, 'opsz': 48},
        'Newsreader-Titular-Medium',
    ),
    ('publicsans_PublicSans[wght].ttf', {'wght': 400}, 'PublicSans-Regular'),
    ('publicsans_PublicSans[wght].ttf', {'wght': 600}, 'PublicSans-SemiBold'),
    ('jetbrainsmono_JetBrainsMono[wght].ttf', {'wght': 400}, 'JetBrainsMono-Regular'),
    ('jetbrainsmono_JetBrainsMono[wght].ttf', {'wght': 500}, 'JetBrainsMono-Medium'),
]
for archivo, ejes, nombre in TRABAJO:
    f = TTFont(src / archivo)
    inst = instantiateVariableFont(f, ejes, updateFontNames=False)
    tmp = Path(tempfile.mkdtemp()) / f'{nombre}.ttf'  # la instancia intermedia no va a la salida
    inst.save(tmp)
    opts = subset.Options()
    opts.flavor = 'woff2'
    opts.layout_features = ['*']
    opts.name_IDs = ['*']
    opts.notdef_outline = True
    opts.hinting = False
    fnt = subset.load_font(str(tmp), opts)
    s = subset.Subsetter(opts)
    s.populate(unicodes=subset.parse_unicodes(UNI))
    s.subset(fnt)
    destino = out / f'{nombre}.woff2'
    subset.save_font(fnt, str(destino), opts)
    print(nombre, destino.stat().st_size)
