# katana de ProjectDiscovery (MIT), binario oficial verificado por sha256 (checksums.txt de la release).
# Corre SIEMPRE detrás de la compuerta (--network container:<compuerta>).
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS descarga
ARG VERSION=1.9.0
ARG SHA256=143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f
RUN wget -q -O /tmp/h.zip "https://github.com/projectdiscovery/katana/releases/download/v${VERSION}/katana_${VERSION}_linux_amd64.zip" \
 && echo "${SHA256}  /tmp/h.zip" | sha256sum -c - \
 && unzip -q /tmp/h.zip katana -d /out

FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates
COPY --from=descarga /out/katana /usr/local/bin/katana
ENV HOME=/tmp
# Uso: -proxy http://127.0.0.1:8080 -rl 10 -jsonl -o /out/x.jsonl (el binario no lee HTTP_PROXY de forma fiable)
ENTRYPOINT ["/usr/local/bin/katana", "-duc", "-silent"]
