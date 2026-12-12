# naabu de ProjectDiscovery (MIT), binario oficial verificado por sha256 (checksums.txt de la release).
# Corre SIEMPRE detrás de la compuerta (--network container:<compuerta>).
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS descarga
ARG VERSION=2.8.0
ARG SHA256=1f03d72ba77b72fd48d603c3e151c2eb83dbf770c5a79fd08e3ed6ac37b767d9
RUN wget -q -O /tmp/h.zip "https://github.com/projectdiscovery/naabu/releases/download/v${VERSION}/naabu_${VERSION}_linux_amd64_musl.zip" \
 && echo "${SHA256}  /tmp/h.zip" | sha256sum -c - \
 && unzip -q /tmp/h.zip naabu -d /out

FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# Build musl oficial: sin libpcap dinámica (ldd no la pide), basta alpine. Solo se usa -s c (connect).
RUN apk add --no-cache ca-certificates
COPY --from=descarga /out/naabu /usr/local/bin/naabu
ENV HOME=/tmp
ENTRYPOINT ["/usr/local/bin/naabu", "-duc", "-silent"]
