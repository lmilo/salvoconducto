# ffuf (MIT) + wordlist pequeña de SecLists (MIT) fijada a commit, ambos verificados por sha256,
# más extra.txt: rutas modernas (métricas, OpenAPI, actuator…) que common.txt no trae.
# Uso: -x http://127.0.0.1:8080 -rate 10 -of json -o /out/x.json ; wordlist en /opt/wordlists/common.txt
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS descarga
ARG VERSION=2.3.0
ARG SHA256=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG SECLISTS_COMMIT=0d0d3f348bf35f373f50c033c05b1ef18c92e4c3
ARG WORDLIST_SHA256=47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a
RUN wget -q -O /tmp/f.tgz "https://github.com/ffuf/ffuf/releases/download/v${VERSION}/ffuf_${VERSION}_linux_amd64.tar.gz" \
 && echo "${SHA256}  /tmp/f.tgz" | sha256sum -c - \
 && mkdir /out && tar -xzf /tmp/f.tgz -C /out ffuf \
 && wget -q -O /tmp/common.txt "https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/common.txt" \
 && echo "${WORDLIST_SHA256}  /tmp/common.txt" | sha256sum -c - \
 && mkdir -p /out/wl && mv /tmp/common.txt /out/wl/common.txt

FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates
COPY --from=descarga /out/ffuf /usr/local/bin/ffuf
COPY --from=descarga /out/wl/common.txt /tmp/seclists.txt
COPY extra.txt /tmp/extra.txt
RUN mkdir -p /opt/wordlists && { cat /tmp/seclists.txt; echo; cat /tmp/extra.txt; } | awk 'NF && !visto[$0]++' > /opt/wordlists/common.txt
ENV HOME=/tmp
ENTRYPOINT ["/usr/local/bin/ffuf"]
