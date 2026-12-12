#!/bin/bash
# Arranca la compuerta: primero el cortafuegos (si falla, no arranca nada), luego el
# resolvedor y el proxy, cada uno con su propio UID sin privilegios.
set -eu
nft -f /opt/salvo/reglas.nft
[ -f /etc/salvo/sets.nft ] && nft -f /etc/salvo/sets.nft
setpriv --reuid=1053 --regid=1053 --clear-groups python3 /opt/salvo/resolvedor.py &
# Laboratorio: la CLI deja la CA del lab en /etc/salvo/lab-ca.pem y el proxy confía SOLO
# en ella para el upstream. Con un cliente real no existe y se verifica contra las públicas.
CA_LAB=()
[ -f /etc/salvo/lab-ca.pem ] && CA_LAB=(--set ssl_verify_upstream_trusted_ca=/etc/salvo/lab-ca.pem)
setpriv --reuid=1001 --regid=1001 --clear-groups mitmdump -q --listen-host 127.0.0.1 --listen-port 8080 \
  --set confdir=/var/lib/salvo/mitm --set connection_strategy=lazy \
  --set block_global=false --set ssl_insecure=false "${CA_LAB[@]}" \
  -s /opt/salvo/addon.py &
# Publica la CA del proxy para que las herramientas confíen en ella.
for _ in $(seq 1 50); do [ -f /var/lib/salvo/mitm/mitmproxy-ca-cert.pem ] && break; sleep 0.1; done
cp /var/lib/salvo/mitm/mitmproxy-ca-cert.pem /var/log/salvo/ca.pem 2>/dev/null || true
echo listo > /var/log/salvo/estado
wait -n
echo "un proceso de la compuerta murió: se apaga todo" >&2
exit 1
