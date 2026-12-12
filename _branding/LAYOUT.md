# salvoconducto · retícula y componentes

El reporte es un solo HTML autocontenido (`plantillas/reporte/reporte.es.html.j2`, parciales
en `plantillas/reporte/html/`). El PDF sale del mismo HTML con el CSS de impresión
(WeasyPrint). Se diseña primero para papel; la pantalla es la misma hoja sobre una mesa.

## Página

| | Carta (por defecto) | A4 (`--papel A4`) |
|---|---|---|
| Tamaño | 215,9 × 279,4 mm | 210 × 297 mm |
| Márgenes | 22 superior · 19 lados · 24 inferior (mm) | iguales |
| Portada | página con nombre `portada`, márgenes de 18 mm, sin encabezado ni pie | igual |

Carta es el default porque es el papel de oficina en Colombia; A4 queda para clientes que
archivan en ese formato. El cambio es solo `@page { size }`: la retícula es la misma.

**Encabezado corrido** (7,5 pt, sans, `--texto-3`): «salvoconducto · Reporte de auditoría de
seguridad» a la izquierda; el cliente a la derecha (sale de la portada con `string-set`).

**Pie corrido**: «Autorización AUT-… · Confidencial» a la izquierda; «Página X de Y» a la
derecha, en `--texto`. Así una hoja suelta siempre dice de qué encargo es y si está completa.

## Retícula

Dos columnas, como un informe de auditoría o un expediente:

```
| rótulos 40 mm (168 px) | texto ≈ 138 mm (≈ 85 caracteres a 10 pt)   |
|  1                     | Resumen ejecutivo                          |
|  PRIORIDAD             | Lo más importante                          |
|  [ALTA]                | Lectura de la cesta de otro usuario…       |
| tabla, tarjeta o sello a todo el ancho ─────────────────────────────|
```

- La columna izquierda lleva el número de sección (titular, tinta de marca), los rótulos de
  subsección en versalitas y los chips que «cuelgan» de una lista. Nunca texto corrido.
- Párrafos, listas y pasos van en la columna de texto: medida cómoda para leer.
- Van a todo el ancho: veredicto, cifras, tablas, tarjetas de hallazgo, el sello y el cierre.
  Se marca con `.ancho` o está en la lista de excepciones de `.seccion > *`.
- En móvil (≤ 760 px) la columna de rótulos desaparece y todo se apila.
- En pantallas anchas (≥ 1180 px) aparece el índice lateral fijo; en móvil, un índice
  plegable arriba.

## Paginación

- Ninguna tarjeta de hallazgo, fila de tabla ni el sello se parte entre páginas
  (`break-inside: avoid`). El costo es algo de blanco al pie de algunas páginas; en papel
  las tarjetas se compactan (referencias de corrido, fichas a 7,75 pt) para que ese blanco
  sea poco.
- Las cabezas de sección y subsección nunca quedan solas al pie (`break-after: avoid`).
- Saltos forzados: después de la portada, después del índice y antes del sello de
  integridad (que siempre abre página, para poder entregarse como hoja aparte).
- Las cabeceras de tabla se repiten en cada página.

## Componentes

### Portada
Logotipo a la izquierda y la marca «CONFIDENCIAL» en una caja de filete a la derecha, sobre
un filete negro. Tipo de documento en versalitas de marca, título en titular a 34 pt en dos
líneas, cliente debajo. Ficha (`dl`) con autorización, firmante, ventana pactada en la zona
horaria del plan, jurisdicciones y fecha de generación. Al pie: la **casilla Auditor**
(nombre y logo opcional del consultor) y las huellas (hash de la autorización y última
entrada de la bitácora). Cierra una nota de confidencialidad. Detrás, a la derecha, el
**sello seco**: el símbolo en tono sobre tono.

### Contenido y leyenda
Índice con número de página (`target-counter`) y la leyenda «cómo leer»: las cinco
severidades con su chip y su significado en lenguaje llano, y los cuatro estados de control.

### Chip de severidad
Cuatro cuadros + nombre en versalitas. Tratamiento por severidad descrito en TOKENS.md.
Los hallazgos sin confirmar dicen «(herramienta)»: esa severidad es la del escáner.

### Tarjeta de hallazgo
`<details>` con `id` = id del hallazgo. Resumen: id en mono, título en serif semibold, host
y CVSS; chip y chevron a la derecha. Cuerpo: descripción, ficha (severidad CVSS con vector,
activo, técnica, origen, CWE), pasos para reproducir, «Cómo corregirlo» en un recuadro con
tinte de marca, referencias y huella de la evidencia cifrada. Los confirmados van abiertos;
lo señalado por herramientas, plegado. Sin JS se despliegan con un clic; al imprimir se
despliega todo (CSS para WeasyPrint, `beforeprint` para el navegador).

### Filtro por severidad
Casillas nativas + `:has()` en CSS: funciona sin JS. Solo se muestra si el navegador
soporta `:has`, y solo en pantalla. Con JS aparece además «Desplegar todo».

### Cifras y cobertura
Tres cifras en titular (confirmados, señalados, controles sin verificar) separadas por
filetes, no tarjetas. La cobertura es un gráfico de unidades: un icono de estado por
control, en el orden de la matriz.

### Tabla de propuesta
Prioridad (texto + chip + «Por confirmar»), qué corregir en serif con el riesgo para el
negocio debajo en sans, quién lo hace, horas en cifras tabulares alineadas a la derecha, ids
enlazados a sus tarjetas. Pie con el total orientativo entre filetes gruesos. En móvil cada
fila se vuelve una ficha con rótulos.

### Matriz de cobertura
Control en serif, referencia, estado con icono y texto, motivo, ids. Una fila por control,
nunca partida.

### Sello de integridad
Recuadro con doble filete en tinta de marca (como un certificado), el símbolo y «Huellas de
este encargo». Ficha con autorización, huella de la autorización, documento firmado (archivo,
tipo de firma y SHA-256), llave Ed25519 pactada, última entrada de la bitácora y fecha. Los
hashes se muestran en bloques de 8 que se copian de corrido (el espacio es margen CSS, no
texto). Debajo, «Cómo comprobar que nada cambió» en cuatro pasos con los comandos exactos.

## Límites del motor del PDF (WeasyPrint 70), aprendidos aquí

- El SVG en línea no hereda `color` ni aplica reglas CSS a sus nodos: los colores van en
  atributos (`TINTA_SEV`, `TINTA_ESTADO`, el sello seco con su hex).
- `inline-flex` se maqueta como bloque: en impresión chips y estados pasan a
  `inline-block`.
- Los selectores `:has()` se evalúan por cada nodo y multiplican el tiempo de render: el
  filtro vive en `@media screen`.
- Grid y flex son caros; las fichas `dl` usan filas flex simples. Un reporte de 11 páginas
  tarda unos 15 s.
