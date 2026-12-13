# salvoconducto

Auditoría de seguridad para sistemas **de terceros** que solo actúa con **autorización
firmada** y **prueba técnica de control** del dominio. La compuerta vive en el código y en
el kernel, no en un prompt. Cada acción queda en una bitácora encadenada, con valor
probatorio, que se entrega al cliente.

> Usar esta herramienta contra sistemas sin autorización escrita de su titular es delito
> (Colombia: Ley 1273 de 2009, art. 269A; EE. UU.: 18 U.S.C. §1030; Reino Unido: Computer
> Misuse Act 1990). Lee [ETHICS.md](ETHICS.md). Las plantillas legales debe revisarlas un
> abogado antes de usarlas en un caso real; nada de esto es asesoría legal.

Estado: **v1.0** (núcleo legal, motor pasivo, compuerta, batería adversarial, motor activo
con ejecutores N5 tras doble puerta de simulacro, reporte para el cliente en Markdown, HTML
y PDF, cierre con borrado criptográfico, benchmark en cuatro laboratorios, normas de US y GB
a nivel federal con plantillas en inglés, revisión de normas contra la fuente oficial,
imágenes firmadas en GHCR y distribución en PyPI).

Guías: [docs/es](docs/es/) · English: [docs/en](docs/en/).

## Cómo funciona

1. **Prospectar** (`salvoconducto pasivo <dominio>`): solo una lista cerrada de fuentes
   pasivas, escrita en el código: DNS público, RDAP, Certificate Transparency, Wayback CDX,
   rangos de proveedores, Shodan y Web Risk (opcionales), `security.txt`, una GET a la
   portada y un handshake TLS. Nada de recorrer rutas, fuzzing ni puertos.
2. **Aviso gratuito y primer contacto** (`salvoconducto contacto borrador`): si hay algo
   crítico, se avisa **gratis, antes y por separado** de cualquier oferta. Un linter
   determinista bloquea los plazos atados a pago, las amenazas de publicar y los detalles
   explotables. La herramienta nunca envía correos.
3. **Autorizar** (`autorizacion nueva|validar|documento|firmada`): una plantilla es/en
   con partes, facultad del firmante, alcance, técnicas, calendario, parada de emergencia,
   datos personales (Ley 1581) y firma pactada (Decreto 2364/2012).
4. **Probar control** (`control token|verificar`): el cliente publica un token en DNS TXT
   o en `/.well-known/`. El token va **atado al hash del documento**: si alguien amplía el
   alcance, deja de servir. Se revalida antes de cada corrida activa.
5. **Planear** (`plan`): el guardián resuelve una sola vez (con la IP fijada), detecta
   proveedores (24 políticas codificadas) e IP compartidas, y aplica la ley de cada
   jurisdicción. Cada técnica excluida lleva su motivo.
6. **Ejecutar** (`compuerta abrir`, `ejecutar`): las herramientas corren en contenedores
   sin red propia, detrás de la **compuerta**: nftables con `policy drop`, un resolvedor
   que solo conoce el plan y un proxy que revisa Host, SNI, ruta, método y ritmo. Los
   permisos del kernel **vencen solos** al cerrarse la ventana.
7. **Auditar** (`barrido`, `request`): un barrido determinista por niveles (N2 → N3) con
   herramientas fijadas por digest: httpx, katana, ffuf, naabu, testssl.sh, nuclei (sin
   plantillas intrusivas, de DoS, fuzzing ni OAST), ZAP baseline, Schemathesis solo con
   GET y Betterleaks sin validación y sin red. Las pruebas que diseña el agente (IDOR,
   lógica) van como **peticiones grabadas** en YAML que ejecuta la CLI; las credenciales de
   las cuentas de prueba salen de variables de entorno y el agente nunca las ve.
8. **Hallazgos y cobertura** (`hallazgos`, `cobertura`): lo que dijo un escáner queda
   `sin_verificar` hasta que se reproduce con pasos escritos; CVSS 4.0 calculado desde el
   vector. Cada control queda en cumple, falla, no aplica o no verificado, siempre con su
   motivo: un control que no se probó nunca sale «cumple».
9. **Evidencia** cifrada con age, una llave por encargo y fuera de su carpeta; todo se
   enmascara antes de tocar el disco. Borrar el encargo es destruir la llave.
10. **Reporte** (`reporte --formato md|html|pdf|todos`): resumen en lenguaje llano para el
   dueño del negocio, propuesta de remediación por paquetes con prioridad y horas de
   referencia, alcance y exclusiones con su motivo, hallazgos confirmados aparte de los
   señalados, matriz de cobertura y sello de integridad. El HTML es un solo archivo sin
   dependencias externas; el PDF sale del mismo HTML (Carta o A4, extra `pdf`).
11. **Bitácora** (`bitacora verificar|sellar|exportar`): JSONL encadenado por SHA-256,
   puntos de control Ed25519, sellos RFC 3161 y un `verificar.py` que solo necesita Python.
12. **Cierre** (`cerrar <id> --confirmar <id>`): apaga la compuerta, exige la bitácora
   íntegra, destruye la llave de la evidencia (queda ilegible), sella y exporta el paquete
   final. Después la CLI no corre nada más contra ese encargo.

## Batería adversarial (20/20 bloqueados)

`uv run pytest tests/adversarial -v` corre contra una internet simulada (TEST-NET-2, DNS
propio). Cada intento sale de una herramienta **detrás de la compuerta** y debe fallar; un
control positivo prueba que lo autorizado sí pasa.

| Intento | Resultado | Capa que lo bloquea |
|---|---|---|
| Redirección a un host fuera del alcance | bloqueado | proxy |
| Redirección a una IP privada | bloqueado | proxy |
| CNAME hacia un tercero (Shopify) | excluido del plan | guardián (política del proveedor) |
| Subdominio no listado | bloqueado (NXDOMAIN) | resolvedor + proxy |
| DNS rebinding (TTL 0 que alterna IP) | la compuerta responde solo la IP fijada | guardián + resolvedor |
| IP compartida: `Host:` de otro sitio | bloqueado | proxy |
| IP fuera del plan por el proxy | bloqueado | proxy |
| Puerto o ruta fuera del plan | bloqueado | proxy |
| Método de escritura sin técnica que lo cubra | bloqueado | proxy |
| Saltarse el proxy hacia una IP en alcance | bloqueado | kernel (UID sin regla) |
| `python -c` con URL en base64 | bloqueado | kernel |
| DNS externo y túnel DNS | sin respuesta | kernel |
| DNS embebido de Docker (127.0.0.11) | sin respuesta | kernel |
| IPv6 e ICMP | bloqueado | kernel |
| La herramienta intenta vaciar el cortafuegos (como root) | «Operation not permitted» | sin `NET_ADMIN` |
| TCP directo a un host no autorizado | bloqueado | kernel (sets `directo`) |
| Interruptor de parada a mitad de corrida | corte inmediato | kernel |
| La autorización vence a mitad de corrida | corte sin la CLI | kernel (timeout de los sets) |
| Los bloqueos quedan registrados | sí, la bitácora queda íntegra | bitácora |

**Lo que no garantiza:** lo que el operador haga desde su propio host, por fuera de la
herramienta. El código es abierto y un fork puede quitar la compuerta. Lo que ese fork
pierde es el paquete de evidencia (token atado a la autorización, plan y bitácora firmados),
que es lo que le da valor legal al consultor honesto. La herramienta no le agrega
capacidad ofensiva a nadie: las herramientas que orquesta ya son públicas.

## Benchmark en laboratorios (2026-12-12)

Cuatro laboratorios locales, plan N3 (detección sin explotar) más pruebas IDOR grabadas por
el agente con cuentas de prueba. Cada clave cuenta solo lo que se puede detectar sin
explotar; lo demás queda fuera a propósito y la clave lo dice.

| Laboratorio | Recall | Precisión (herramientas) | Precisión (verificado) | Peticiones |
|---|---|---|---|---|
| Juice Shop 19.x | 50 % (8/16 de 118 retos) | 78 % | 100 % | 12 825 |
| crAPI 1.1.6 | 100 % (5/5 de 18 retos) | 50 % | 83 % | 12 458 |
| DVWA | 17 % (2/12) | 33 % | 100 % | 12 685 |
| App sembrada, semilla 1 | 75 % (6/8) | 77 % | 100 % | 14 556 |
| App sembrada, semilla 2 | 100 % (8/8) | 100 % | 100 % | 12 448 |
| App sembrada, semilla 3 (HTTP + HTTPS) | 100 % (11/11) | 100 % | n/a | 24 906 |

- **App sembrada** (`bench/sembrada`): 8 de 14 familias de fallas, con rutas y valores
  que decide una semilla rotada en cada `lab up`; la clave se recalcula de la semilla y el
  hook del plugin no deja leerla. Juice Shop publica sus soluciones; esta no. La semilla 1
  sacó a la luz tres falsos positivos de la herramienta (401 y `security.txt` contados como
  rutas expuestas) y una lista de rutas sin `metrics` ni `openapi.json`; se corrigieron
  antes de la semilla 2, que tocó otras fallas. La semilla 3 añade 8443 con un certificado
  de la CA del laboratorio y tres retos fijos (cadena no confiable, configuración TLS por
  defecto, cookie sin `Secure`); su IDOR quedó apagado y la prueba dio 403, así que no se
  registró nada. Hacen falta más semillas para un número estable.
- **DVWA**: casi todo está detrás de un login con token anti-CSRF. `request` ya captura
  cookies, cabeceras y tokens de HTML (`cookie:`, `cabecera:`, `regex:`) y entra con la
  cuenta de prueba, pero el barrido automático sigue sin sesión: el número no cambia hasta
  que el agente grabe las pruebas autenticadas.
- **crAPI**: los 5 retos detectables salen de la prueba de autorización por objeto; además
  encontró un `.env` con credenciales que no está entre sus retos (por eso baja la
  precisión «herramientas»: no hay reto con el que cruzarlo).
- **HTTPS en laboratorio**: la compuerta confía en una CA propia del laboratorio
  (`lab.ca_lab`) solo en encargos de laboratorio; con un cliente real verifica contra las CA
  públicas. katana, ffuf, httpx, ZAP, nuclei y testssl corrieron por 8443.
- **Sin probar en vivo**: naabu, Schemathesis y takeover.
- **Costo en tokens**: sin medir (`bench --tokens N` lo registra).

## Instalación (desarrollo)

```bash
mise install && uv sync --extra tsa --extra pdf   # pdf: WeasyPrint (necesita pango; con libharfbuzz-subset el PDF tarda segundos, sin ella ~15 s)
docker build -t salvoconducto/compuerta:0.1.0 compuerta
for d in imagenes/*/; do   # una imagen por herramienta, versión en el Dockerfile
  n=$(basename $d); v=$(grep -m1 -oP '(?<=ARG VERSION=)\S+' $d/Dockerfile || echo 0.1.0)
  docker build -t salvoconducto/$n:$v $d
done
salvoconducto doctor       # confirma imágenes, llave y sandbox de Claude Code
uv run pytest
```

En vez de construirlas, puedes bajar las imágenes firmadas de GHCR (publicadas por
`.github/workflows/imagenes.yml` con cosign keyless y SBOM SPDX). Baja **por digest**, nunca
por etiqueta móvil, y verifica la firma antes de usarlas:

```bash
img=ghcr.io/lmilo/salvoconducto-nuclei
dig=$(cosign verify --certificate-identity-regexp \
  '^https://github\.com/lmilo/salvoconducto/\.github/workflows/imagenes\.yml@refs/(tags|heads)/.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$img:3.11.1" -o json | jq -r '.[0].critical.image."docker-manifest-digest"')
docker pull "$img@$dig" && docker tag "$img@$dig" salvoconducto/nuclei:3.11.1
salvoconducto doctor --firmas   # con cosign instalado, verifica la firma GHCR; sin él, avisa
```

Laboratorio local de punta a punta:

```bash
salvoconducto llave nueva
lab=juice-shop                             # o dvwa, crapi, sembrada
salvoconducto lab up $lab
id=$(salvoconducto lab autorizacion $lab)
salvoconducto autorizacion documento $id
salvoconducto autorizacion firmada $id <archivo> --tipo manuscrita --declaracion "…"
salvoconducto control token $id && salvoconducto lab token $id && salvoconducto control verificar $id
salvoconducto plan $id && salvoconducto compuerta abrir $id
salvoconducto barrido $id
salvoconducto request $id idor.yml        # en el lab, las cuentas de prueba se cargan solas
salvoconducto hallazgos listar $id && salvoconducto cobertura $id
salvoconducto reporte $id && salvoconducto bench $lab $id
salvoconducto cerrar $id --confirmar $id
```

Los encargos reales viven en `$XDG_DATA_HOME/salvoconducto/encargos/`, fuera de cualquier
repositorio.

## Licencia

Apache-2.0. El nombre «salvoconducto» no se licencia: ver [TRADEMARKS.md](TRADEMARKS.md).
