# salvoconducto · tokens

Fuente de verdad en código: `plantillas/reporte/html/estilos.css` (`:root`) y los mapas
`TINTA_SEV` / `TINTA_ESTADO` de `plantillas/reporte/html/macros.html.j2` (el SVG en línea
del motor del PDF no hereda `color`, así que esos colores van en atributos y deben coincidir
con esta tabla).

## Color

Contraste WCAG 2.2 medido con la fórmula de luminancia relativa, sobre el papel de pantalla
(`#FBF9F4`) y sobre blanco (papel impreso). «Gris» es el valor sRGB equivalente al pasar a
escala de grises (0 negro, 255 blanco).

### Base

| Token | Hex | Uso | Papel | Blanco | Gris |
|---|---|---|---|---|---|
| `--texto` | `#1B1D21` | Texto principal | 16,04 | 16,88 | 29 |
| `--texto-2` | `#45484F` | Texto secundario, explicaciones | 8,70 | 9,16 | 72 |
| `--texto-3` | `#646872` | Rótulos, metadatos, pies | 5,30 | 5,58 | 104 |
| `--marca` | `#1F3A5F` | Tinta de sello: símbolo, números de sección, enlaces | 10,91 | 11,48 | 57 |
| `--marca-tinte` | `#E7ECF2` | Fondo de «Cómo corregirlo» (marca encima: 9,67) | — | — | 235 |
| `--papel` | `#FBF9F4` | Hoja en pantalla (impreso: blanco) | — | — | — |
| `--mesa` | `#E9E6DF` | Fondo alrededor de la hoja en pantalla | — | — | — |
| `--filete` | `#D5D0C6` | Filetes finos entre filas (decorativo, no informativo) | 1,46 | 1,54 | 208 |
| `--filete-fuerte` | `#A39D92` | Bordes de tarjeta y casillas | 2,56 | 2,69 | 158 |
| sello seco | `#EDE9E0` | Relieve de la portada (textura, sin información) | — | 1,21 | — |

Todo texto pasa AA (≥ 4,5:1) sobre papel y sobre blanco. El texto más tenue sobre un tinte
(`--texto-3` sobre el tinte de media) queda en 4,81.

### Severidad

| Severidad | Hex | Texto sobre papel | Sobre su tinte | Tinte | Tratamiento del chip | Cuadros llenos |
|---|---|---|---|---|---|---|
| Crítica | `#9B1B30` | 7,70 | blanco sobre el color: 8,10 | `#F7E6E7` | Invertido: fondo de color, texto blanco | ■■■■ |
| Alta | `#A3440F` | 5,89 | 5,26 | `#F8EADF` | Tinte + borde de 1,5 px | ■■■□ |
| Media | `#7D5E06` | 5,74 | 5,21 | `#F4EEDB` | Tinte + borde de 1 px | ■■□□ |
| Baja | `#2C6766` | 6,16 | 5,49 | `#E1EFEE` | Sin fondo, borde punteado | ■□□□ |
| Informativa | `#5E636B` | 5,75 | 5,20 | `#EEEEEB` | Sin borde | □□□□ |

**En gris los cinco colores caen entre 80 y 99**: no se distinguen por color, y es a
propósito no fingir que sí. La severidad se lee siempre por tres canales que sobreviven a una
impresora en blanco y negro:

1. **Texto**: el nombre de la severidad en el chip, siempre.
2. **Forma**: cuatro cuadros, llenos según la severidad (de 4 a 0).
3. **Tratamiento**: invertido → borde grueso → borde fino → punteado → sin borde.

El borde izquierdo de cada tarjeta de hallazgo repite el color (y la baja lo hace punteado),
pero nunca es la única pista.

### Estado de los controles (matriz de cobertura)

| Estado | Hex | Papel | Forma |
|---|---|---|---|
| Cumple | `#2D6A3E` | 6,15 | Círculo lleno con visto |
| Falla | `#9B1B30` | 7,70 | Cuadrado lleno con equis |
| No verificado | `#7D5E06` | 5,74 | Círculo punteado con punto |
| No aplica | `#646872` | 5,30 | Círculo de trazo con raya |

## Tipografía

Tres familias OFL, todas **sin Reserved Font Name**. Eso importa: recortar una fuente a
latín es modificarla, y la OFL prohíbe que una versión modificada use un nombre reservado.
Source Serif 4 («Source») e IBM Plex («Plex») se descartaron por eso, aunque eran
candidatas naturales. Se evitaron Inter y Roboto por pedido expreso y porque son la voz por
defecto de las interfaces, justo lo contrario de un documento.

| Rol | Familia | Por qué |
|---|---|---|
| Lectura (serif) | **Newsreader** (Production Type, 2020) | Diseñada para leer texto largo en pantalla con la sobriedad de un periódico. Tiene eje óptico: la misma familia da un corte de texto robusto a 10 pt y un corte de titular fino para la portada. Cifras de caja alta parejas. |
| Datos (sans) | **Public Sans** (USWDS, gobierno de EE. UU.) | Hecha para formularios y documentos públicos: neutral, institucional, muy legible en tamaños chicos. Da a rótulos, tablas y metadatos el tono de un formato oficial y contrasta bien con la serif. |
| Hashes (mono) | **JetBrains Mono** | Cero con punto, `1`/`l`/`I` inconfundibles y ancho fijo: un hash se compara carácter por carácter sin ambigüedad. |

### Cortes que se incrustan

Instanciados desde las fuentes variables de `github.com/google/fonts` (repositorio oficial de
Google Fonts) y recortados a latín en WOFF2 con fontTools. Cada familia lleva su `OFL-*.txt`
en `plantillas/reporte/fuentes/`.

| Archivo | Ejes | Uso |
|---|---|---|
| `Newsreader-Texto-Regular.woff2` | wght 400, opsz 14 | Párrafos |
| `Newsreader-Texto-SemiBold.woff2` | wght 600, opsz 14 | Títulos de hallazgo, h3, negritas |
| `Newsreader-Texto-Italic.woff2` | wght 400, opsz 14 | Énfasis |
| `Newsreader-Titular-Medium.woff2` | wght 500, opsz 48 | Portada, h2, veredicto, cifras |
| `PublicSans-Regular.woff2` / `-SemiBold` | wght 400 / 600 | Rótulos, tablas, metadatos, pies |
| `JetBrainsMono-Regular.woff2` | wght 400 | Hashes, ids, hosts, comandos |

Subconjunto: `U+0000-00FF, U+0131, U+0152-0153, U+02C6, U+02DA, U+02DC, U+2000-206F,
U+20AC, U+2122, U+2190-2193, U+2212, U+2215, U+25A0-25A1` (todo el español, comillas
latinas, rayas y flechas). Peso total: unos 150 KB.

### Escala

Razón aproximada de 1,25 (tercera mayor). Pantalla en `rem` (base 16 px; el cuerpo va a
17 px); impresión en puntos.

| Rol | Pantalla | Impresión | Familia |
|---|---|---|---|
| Título de portada | 52 px | 34 pt | Titular |
| Cliente en portada | 26 px | 17 pt | Titular |
| h2 de sección y su número | 32 px | 20 pt | Titular |
| Veredicto | 24 px | 15 pt | Titular |
| h3 / título de hallazgo | 19 / 18 px | 10,5 pt | Serif 600 |
| Cuerpo | 17 px, interlínea 1,6 | 10 pt, interlínea 1,5 | Serif |
| Tablas | 13 px | 8,5 pt | Sans |
| Rótulos (versalitas simuladas) | 11 px, +0,08 em, mayúsculas | 6,75–7 pt | Sans 600 |
| Hashes | 13 px | 7,5 pt | Mono |
| Encabezado y pie corridos | — | 7,5 pt | Sans |

## Espaciado

Base de 4 px: `--e1` 4 · `--e2` 8 · `--e3` 12 · `--e4` 16 · `--e5` 24 · `--e6` 32 ·
`--e7` 48 · `--e8` 64. En impresión se usan milímetros equivalentes (3–12 mm).

## Radios y sombras

Esquinas rectas en todo lo que es documento (tarjetas, sello, tablas). Solo los chips de
severidad y los botones llevan 2 px. Una sola sombra, la de la hoja sobre la mesa en
pantalla; en papel no hay sombras.
