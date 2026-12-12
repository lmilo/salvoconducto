# nuclei de ProjectDiscovery (MIT), binario oficial verificado por sha256 (checksums.txt de la release).
# Corre SIEMPRE detrás de la compuerta (--network container:<compuerta>).
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS descarga
ARG VERSION=3.11.1
ARG SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
RUN wget -q -O /tmp/h.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${VERSION}/nuclei_${VERSION}_linux_amd64.zip" \
 && echo "${SHA256}  /tmp/h.zip" | sha256sum -c - \
 && unzip -q /tmp/h.zip nuclei -d /out

FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS nuclei-base
RUN apk add --no-cache ca-certificates
COPY --from=descarga /out/nuclei /usr/local/bin/nuclei
ENV HOME=/tmp
# Uso: -proxy http://127.0.0.1:8080 -rl 10 -jsonl -o /out/x.jsonl (el binario no lee HTTP_PROXY de forma fiable)
# Plantillas fijadas y horneadas: la imagen es read-only y no debe descargar nada.
FROM descarga AS plantillas
ARG TPL_VERSION=10.5.4
ARG TPL_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2
RUN wget -q -O /tmp/t.tgz "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${TPL_VERSION}.tar.gz" \
 && echo "${TPL_SHA256}  /tmp/t.tgz" | sha256sum -c - \
 && mkdir -p /opt/nuclei-templates \
 && tar -xzf /tmp/t.tgz -C /opt/nuclei-templates --strip-components=1 \
 && grep -rl 'unsafe: true' /opt/nuclei-templates/http > /opt/nuclei-excluir-unsafe.txt
# Las plantillas `unsafe` mandan HTTP malformado a propósito (smuggling, cuerpos que no
# llegan): el proxy de la compuerta no puede mediarlas y cuelgan a nuclei. Se excluyen.

FROM nuclei-base
COPY --from=plantillas /opt/nuclei-templates /opt/nuclei-templates
COPY --from=plantillas /opt/nuclei-excluir-unsafe.txt /opt/nuclei-excluir-unsafe.txt
# Uso: -duc -ni -t /opt/nuclei-templates/... (sin actualización de binario, sin interactsh)
ENTRYPOINT ["/usr/local/bin/nuclei", "-duc", "-ni", "-nmhe"]
