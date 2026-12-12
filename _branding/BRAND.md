# salvoconducto · marca y voz

## Qué es la marca

Un salvoconducto es el documento que deja pasar a alguien por donde no podría sin él. La
herramienta hace eso con una auditoría: solo pasa lo que una autorización firmada permite, y
todo lo que pasa queda sellado. La marca tiene que verse como ese documento: algo que se
guarda en una carpeta, se firma, se muestra a un abogado y se puede verificar años después.

No es una marca de producto SaaS. No vende urgencia, no asusta, no promete «blindaje».

## Piezas

| Archivo | Uso |
|---|---|
| `simbolo.svg` | Sello en tinta (azul `#1F3A5F`). Favicon, avatar del repositorio, marca del pie del reporte, cabeza del sello de integridad. |
| `simbolo-una-tinta.svg` | El mismo sello en negro, para fax, sellos de caucho, grabado o fotocopia. |
| `logotipo.svg` | Sello + wordmark «salvoconducto». Portada del reporte, README, encabezados. |
| `logotipo-una-tinta.svg` | Logotipo en negro puro, para impresión a una tinta. |

Los cuatro son contornos (no dependen de tener la fuente instalada). Se generan desde
Newsreader con fontTools; el script vive fuera del repo y se puede reconstruir con lo que dice
TOKENS.md.

**Símbolo.** Un sello circular con borde moleteado de 56 dientes finos (como el canto de una
moneda o el relieve de un sello seco), un filete interior y una «s» de Newsreader Bold en
óptica de titular. El borde fino se funde en un anillo a 16 px, así que el favicon sigue
leyéndose como sello y no como insignia de premio (por eso no se usan dientes grandes).

**Wordmark.** «salvoconducto» en minúscula, Newsreader Medium en óptica de titular, con
tracking casi neutro. La minúscula baja la voz: es un documento, no un cartel.

### Reglas

- Área de respeto: la altura de la «s» del símbolo alrededor de todo el logotipo.
- Tamaño mínimo: símbolo 14 px en pantalla y 4 mm impreso; logotipo 120 px y 32 mm.
- Solo dos tratamientos: tinta azul con wordmark casi negro (`logotipo.svg`) o todo en una
  tinta. No se recolorea con los colores de severidad, no se pone sobre fotos, no lleva sombra,
  degradado ni contorno.
- El «sello seco» de la portada es el símbolo en tono sobre tono (`#EDE9E0` sobre papel), sin
  tinta: alude al relieve de las notarías. Nunca a más contraste que eso: es textura, no
  información.

### Co-marca con el auditor

salvoconducto va al frente. El consultor que entrega el reporte aparece en la casilla
«Auditor» de la portada: su nombre (sale de la autorización) y, si lo pasa con
`--logo-auditor`, su logo a 36 px de alto como máximo, dentro de una caja con filete. Nunca
en el encabezado, nunca más grande que el logotipo de salvoconducto. Es la misma lógica de un
formato oficial: el formato es de la entidad, la firma es de quien lo diligencia.

El nombre «salvoconducto» no se licencia con el código (ver `TRADEMARKS.md`): un fork que
quite la compuerta no puede usar la marca.

## Voz

Le hablamos al dueño de una PyME en Colombia que no es técnico, a su equipo de desarrollo y,
quizá, a su abogado. Los tres leen el mismo documento.

- **Tú, nunca usted ni vos.** «Tu sitio», «tus clientes». Cercano sin ser informal.
- **Primero el veredicto, en una frase.** Luego el detalle. Como un dictamen de auditoría.
- **Hechos con su fuente.** Lo confirmado a mano va separado de lo que dijo una herramienta.
  Cada «no verificado» lleva su motivo.
- **Sin alarmismo.** Se dice qué puede pasar y qué hay que hacer, no «tu negocio está en
  peligro». Las severidades describen, no asustan.
- **Sin promesas.** Nada de «100 % seguro», «blindado», «garantizado». Las horas son una
  referencia, no una cotización.
- **Precisión legal sin jerga legal.** Se nombran las normas cuando importan (Ley 1581,
  Ley 1273) y se aclara que la herramienta no presta asesoría legal.

| Sí | No |
|---|---|
| «Un cliente registrado puede ver información de otros clientes solo cambiando un número en la dirección.» | «¡Vulnerabilidad crítica de IDOR detectada!» |
| «Quedaron 11 áreas sin revisar: eso no significa que estén bien.» | «Tu sitio pasó la auditoría.» |
| «Las horas son una referencia para un sitio pequeño.» | «Lo arreglamos en 4 horas.» |
| «Esto lo reportó un escáner y no se ha reproducido a mano.» | «Posible amenaza grave.» |

## Lo que la marca nunca hace

Estética de tablero (tarjetas flotantes, KPIs gigantes en colores), degradados,
glassmorphism, «look IA» (morados neón, brillos), emojis o iconos de pictogramas genéricos.
Los iconos son trazos SVG propios, del mismo grosor que los filetes del documento.
