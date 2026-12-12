# Cliente HTTP mínimo para `salvoconducto request` (requests grabados del agente).
# Solo stdlib: menos superficie. Corre detrás de la compuerta; la petición (con las
# credenciales de la cuenta de prueba ya inyectadas por la CLI) entra por stdin.
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache python3 ca-certificates
COPY peticion.py /opt/salvo/peticion.py
ENV HOME=/tmp
ENTRYPOINT ["python3", "-I", "/opt/salvo/peticion.py"]
