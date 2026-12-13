# Cierre

El cierre entrega el paquete y **destruye la llave** de la evidencia: después la CLI no
corre nada más contra ese encargo.

## 1. Reporte final

```bash
salvoconducto reporte <id> --formato todos
```

Resumen en lenguaje llano para el dueño del negocio, remediación por paquetes con prioridad
y horas de referencia, alcance y exclusiones con su motivo, hallazgos confirmados aparte de
los señalados, matriz de cobertura y sello de integridad. El HTML es un solo archivo; el PDF
sale del mismo HTML (extra `pdf`).

## 2. Bitácora

```bash
salvoconducto bitacora verificar <id>
salvoconducto bitacora sellar <id>
salvoconducto bitacora exportar <id>
```

JSONL encadenado por SHA-256, puntos de control Ed25519 y sellos RFC 3161. El paquete lleva
un `verificar.py` que solo necesita Python: el cliente puede comprobar la integridad sin la
herramienta.

## 3. Cerrar

```bash
salvoconducto cerrar <id> --confirmar <id>
```

Apaga la compuerta, **exige la bitácora íntegra**, destruye la llave de la evidencia (las
piezas age quedan ilegibles), sella y exporta el paquete final. Borrar el encargo es destruir
la llave: no hay copia.

## Revisar que las normas sigan vigentes

Entre encargos, confirma que las leyes en las que se apoya el motor no cambiaron:

```bash
salvoconducto actualizar --normas       # informe en reportes/normas-<fecha>.md
```

Baja cada fuente oficial (sin seguir redirecciones a otro dominio), compara contra la huella
guardada y marca lo que cambió y si el literal de autorización de una norma ya no aparece.
Nunca edita las normas: lo revisa una persona.
