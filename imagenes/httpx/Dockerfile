# httpx de ProjectDiscovery (MIT), binario oficial verificado por sha256.
# Corre SIEMPRE detrás de la compuerta (--network container:<compuerta>).
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS descarga
ARG VERSION=1.13.1
ARG SHA256=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866
RUN wget -q -O /tmp/h.zip "https://github.com/projectdiscovery/httpx/releases/download/v${VERSION}/httpx_${VERSION}_linux_amd64.zip" \
 && echo "${SHA256}  /tmp/h.zip" | sha256sum -c - \
 && unzip -q /tmp/h.zip httpx -d /out

FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates
COPY --from=descarga /out/httpx /usr/local/bin/httpx
ENV HOME=/tmp
ENTRYPOINT ["/usr/local/bin/httpx", "-duc", "-silent"]
