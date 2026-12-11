# Sonda de la batería adversarial: herramientas genéricas para INTENTAR salirse del
# alcance (curl, python, dig, nc). Solo se usa en pruebas, contra la internet simulada.
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache curl python3 bind-tools netcat-openbsd nftables ca-certificates
ENV HOME=/tmp
