# Publicar (mantenimiento)

Solo para quien mantiene el paquete. Dos workflows automatizan la distribución; ninguno
usa tokens largos.

## PyPI — Trusted Publishing

`.github/workflows/publicar.yml` se dispara con un tag `v*` y elige destino por el nombre:

- `v1.0.0rc1` (prerelease, lleva `rc`) → **TestPyPI**, entorno `testpypi`.
- `v1.0.0` (final) → **PyPI**, entorno `pypi`.

### Una sola vez: registrar el pending publisher

Antes del primer tag, registra el publicador de confianza en cada índice. No se sube nada
todavía: es un formulario que autoriza al workflow a publicar vía OIDC.

En **test.pypi.org** → *Your projects* → *Publishing* → *Add a pending publisher*, y en
**pypi.org** igual. En ambos, con estos valores:

| Campo | Valor |
|---|---|
| PyPI Project Name | `salvoconducto` |
| Owner | `lmilo` |
| Repository name | `salvoconducto` |
| Workflow name | `publicar.yml` |
| Environment name | `testpypi` (en TestPyPI) / `pypi` (en PyPI) |

Crea también los dos entornos en GitHub (*Settings → Environments*): `testpypi` y `pypi`.

### Publicar

```bash
# prueba primero en TestPyPI
git tag v1.0.0rc1 && git push origin v1.0.0rc1
# cuando el workflow termine, verifica la instalación:
uvx --from salvoconducto==1.0.0rc1 --index https://test.pypi.org/simple/ \
  --index-strategy unsafe-best-match salvoconducto doctor
# si todo bien, el final:
git tag v1.0.0 && git push origin v1.0.0
```

## Imágenes — GHCR firmadas

`.github/workflows/imagenes.yml` (en tag `v*` o a mano con *Run workflow*) construye las 13
imágenes, las publica en `ghcr.io/lmilo/salvoconducto-*`, las firma con cosign keyless y
adjunta un SBOM SPDX firmado. Para probar sin un tag de versión, lánzalo a mano desde una
rama: usa la etiqueta de prueba del input.
