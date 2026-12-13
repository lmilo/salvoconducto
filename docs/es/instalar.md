# Instalar

## Desde PyPI (uso)

```bash
uvx salvoconducto doctor         # sin instalar nada permanente
# o, para dejarlo instalado:
uv tool install salvoconducto
```

`doctor` revisa Docker, las imágenes, la llave del operador y el sandbox de Claude Code
(capa 4). Marca en rojo lo que impide trabajar y en amarillo lo que es opcional.

## Imágenes de las herramientas

Las herramientas corren en contenedores sin red propia, detrás de la compuerta. Puedes
**bajarlas firmadas** de GHCR (recomendado) o construirlas.

Bajar por digest y verificar la firma cosign antes de usarlas (ver el README para el bucle
completo con `jq`):

```bash
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/lmilo/salvoconducto/\.github/workflows/imagenes\.yml@refs/(tags|heads)/.+$' \
  ghcr.io/lmilo/salvoconducto-nuclei:3.11.1
salvoconducto doctor --firmas    # con cosign instalado, verifica la firma GHCR
```

Construirlas en local (requiere Docker con buildx):

```bash
docker build -t salvoconducto/compuerta:0.1.0 compuerta
for d in imagenes/*/; do
  n=$(basename "$d"); v=$(grep -m1 -oP '(?<=ARG VERSION=)\S+' "$d/Dockerfile" || echo 0.1.0)
  docker build -t "salvoconducto/$n:$v" "$d"
done
```

## Desarrollo

```bash
mise install && uv sync --extra tsa --extra pdf
uv run pytest
```

La llave del operador firma la bitácora. Créala cifrada con una frase:

```bash
export SALVOCONDUCTO_CLAVE='…'
salvoconducto llave nueva
```
