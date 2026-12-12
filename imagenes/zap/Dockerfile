# ZAP 2.17.1 (stable) por digest, Apache-2.0. Solo zap-baseline.py (spider + reglas pasivas).
# Funciona con --read-only --user 2000:2000 y solo /tmp tmpfs, siempre que:
#   -e HOME=/tmp                      (ZAP no tiene HOME para uid 2000)
#   -v <dir_salida_escribible>:/zap/wrk:rw   (el script escribe aquí el informe; /zap/wrk no existe en la imagen)
#   -z "-dir /tmp/zap-home ..."       (home de ZAP en tmpfs)
# Proxy upstream (verificado: sin proxy escuchando falla con "Connect to http://127.0.0.1:8080 failed"):
#   -z "-dir /tmp/zap-home -config start.checkForUpdates=false -config network.connection.httpProxy.enabled=true \
#       -config network.connection.httpProxy.host=127.0.0.1 -config network.connection.httpProxy.port=8080 -config spider.thread=1"
# Informe: zap-baseline.py -t URL -m 1 -J zap.json -I   (-I = no fallar por warnings; rc 0/1/2/3)
FROM ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
# La etiqueta local la toma el README de esta línea.
ARG VERSION=2.17.1
