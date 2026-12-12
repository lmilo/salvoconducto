# betterleaks (MIT), sucesor de gitleaks; binario oficial verificado por sha256. Uso OFFLINE (--network none).
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS descarga
ARG VERSION=1.10.1
ARG SHA256=c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e
RUN wget -q -O /tmp/b.tgz "https://github.com/betterleaks/betterleaks/releases/download/v${VERSION}/betterleaks_${VERSION}_linux_x64.tar.gz" \
 && echo "${SHA256}  /tmp/b.tgz" | sha256sum -c - \
 && mkdir /out && tar -xzf /tmp/b.tgz -C /out betterleaks

FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPY --from=descarga /out/betterleaks /usr/local/bin/betterleaks
ENV HOME=/tmp
ENTRYPOINT ["/usr/local/bin/betterleaks"]
