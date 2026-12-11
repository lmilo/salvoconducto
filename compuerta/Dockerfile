# Compuerta de red de salvoconducto (PLAN §1.2, capa 2). Único contenedor con NET_ADMIN.
# Imagen base fijada por digest: nunca por tag (lección del incidente de Trivy, 2026).
# Debian slim y no Alpine: mitmproxy trae wheels glibc; en musl compila desde fuente.
FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN apt-get update && apt-get install -y --no-install-recommends nftables \
 && apt-get clean \
 && pip install --no-cache-dir --only-binary=:all: "mitmproxy==12.3.1" "dnslib==0.9.26" \
 && groupadd -r -g 1001 salvoproxy && useradd -r -M -u 1001 -g salvoproxy salvoproxy \
 && groupadd -r -g 1053 salvodns && useradd -r -M -u 1053 -g salvodns salvodns \
 && mkdir -p /var/lib/salvo/mitm /var/log/salvo /etc/salvo \
 && chown salvoproxy:salvoproxy /var/lib/salvo/mitm
COPY reglas.nft resolvedor.py addon.py entrypoint.sh /opt/salvo/
RUN chmod 0555 /opt/salvo/entrypoint.sh
ENTRYPOINT ["/opt/salvo/entrypoint.sh"]
