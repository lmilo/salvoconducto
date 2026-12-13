# Install

## From PyPI (use)

```bash
uvx salvoconducto doctor         # nothing installed permanently
# or install it:
uv tool install salvoconducto
```

`doctor` checks Docker, the tool images, the operator key and the Claude Code sandbox
(layer 4). Red means it blocks work; yellow means it is optional.

## Tool images

The tools run in containers with no network of their own, behind the gate. Pull them
**signed** from GHCR (recommended) or build them.

Pull by digest and verify the cosign signature before use (see the README for the full
`jq` loop):

```bash
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/lmilo/salvoconducto/\.github/workflows/imagenes\.yml@refs/(tags|heads)/.+$' \
  ghcr.io/lmilo/salvoconducto-nuclei:3.11.1
salvoconducto doctor --firmas    # with cosign installed, verifies the GHCR signature
```

Build locally (needs Docker with buildx):

```bash
docker build -t salvoconducto/compuerta:0.1.0 compuerta
for d in imagenes/*/; do
  n=$(basename "$d"); v=$(grep -m1 -oP '(?<=ARG VERSION=)\S+' "$d/Dockerfile" || echo 0.1.0)
  docker build -t "salvoconducto/$n:$v" "$d"
done
```

## Development

```bash
mise install && uv sync --extra tsa --extra pdf
uv run pytest
```

The operator key signs the log. Create it encrypted with a passphrase:

```bash
export SALVOCONDUCTO_CLAVE='…'
salvoconducto llave nueva
```
