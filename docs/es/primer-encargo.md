# Primer encargo

El flujo va de prospectar a cerrar. Nada activo corre sin autorización firmada **y** prueba
de control. Si solo quieres practicar, hazlo antes en el [laboratorio](laboratorio.md).

## 1. Prospectar (pasivo)

```bash
salvoconducto pasivo cliente.com
```

Solo fuentes pasivas escritas en el código (DNS público, RDAP, CT, Wayback, `security.txt`,
una GET a la portada, un handshake TLS). No recorre rutas ni puertos.

## 2. Aviso gratuito y primer contacto

Si aparece algo crítico, se avisa **gratis y por separado** de cualquier oferta:

```bash
salvoconducto contacto borrador cliente.com
```

Un linter bloquea plazos atados a pago, amenazas de publicar y detalles explotables. La
herramienta **nunca** envía correos: tú decides cómo y cuándo.

## 3. Autorizar

```bash
salvoconducto autorizacion nueva    # crea autorizacion.yml a partir de una plantilla
salvoconducto autorizacion validar <id>
salvoconducto autorizacion documento <id>              # el PDF/MD legible para firmar
salvoconducto autorizacion firmada <id> <archivo> --tipo manuscrita --declaracion "…"
```

La plantilla cubre partes, facultad del firmante, alcance, técnicas, calendario, parada de
emergencia, datos personales y firma pactada. Las plantillas legales **debe revisarlas un
abogado** antes de un caso real.

## 4. Probar control

El cliente publica un token (DNS TXT o `/.well-known/`) atado al **hash del documento**: si
alguien amplía el alcance, deja de servir.

```bash
salvoconducto control token <id>       # te da el valor a publicar
salvoconducto control verificar <id>
```

## 5. Planear y ejecutar

```bash
salvoconducto plan <id>            # el guardián resuelve, detecta proveedores e IP compartidas
salvoconducto compuerta abrir <id>
salvoconducto barrido <id> --hasta-nivel 3     # N2 descubrimiento, N3 vulnerabilidades
salvoconducto request <id> <peticion.yml>      # pruebas IDOR/lógica grabadas por el agente
```

Las técnicas N5 con ejecutor (`auth.fuerza_bruta`, `explotacion.escritura`) exigen **doble
puerta**: primero un `--simulacro`, luego la corrida real con `--confirmar <id>`.

## 6. Hallazgos, cobertura y reporte

```bash
salvoconducto hallazgos <id>
salvoconducto cobertura <id>
salvoconducto reporte <id> --formato todos     # md, html y pdf
```

Lo que dijo un escáner queda `sin_verificar` hasta reproducirse con pasos escritos. Un
control que no se probó nunca sale «cumple».

Al terminar, sigue el [cierre](cierre.md).
