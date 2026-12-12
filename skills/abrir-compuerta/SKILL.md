---
name: abrir-compuerta
description: Abre y cierra la compuerta de red de un encargo ya validado y con control verificado. Úsala justo antes de auditar y al terminar la sesión activa.
---

# Abrir la compuerta

La compuerta (capa 2) es la garantía real: el kernel corta toda conexión fuera del plan aprobado. Los hooks del plugin son un extra.

## Antes de abrir
- `autorizacion validar` y `control verificar` pasaron, y el usuario aprobó el `plan`.
- Opcional: `salvoconducto doctor` para ver Docker, imágenes, llave y el estado del sandbox de Claude Code. Un aviso de capa 4 no impide abrir.

## Pasos
1. `salvoconducto compuerta abrir <AUTH>`. Si la CLI se niega (ventana vencida, token ausente, objetivo no válido), informa el motivo tal cual; **no** busques rodeos.
2. Desde aquí todo contacto con el alcance va por `salvoconducto ejecutar`, `request` o `barrido`. Jamás `curl`, `python`, `nmap` ni WebFetch contra el alcance: el hook lo niega y queda en bitácora.
3. Al terminar o ante cualquier duda: `salvoconducto compuerta cerrar <AUTH>`. Al vencer la ventana, el corte lo aplica el kernel.

## Laboratorio
Objetivos `entorno: laboratorio` solo existen si los levantó la CLI (`lab up`); el flujo es idéntico. Ninguna variable ni flag habilita IP privadas fuera de ese modo.
