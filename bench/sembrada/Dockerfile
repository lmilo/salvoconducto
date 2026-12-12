# App sembrada del laboratorio: fallas elegidas por la semilla (SALVO_SEMILLA).
FROM alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache python3 openssl
COPY fallas.py app.py /opt/sembrada/
WORKDIR /opt/sembrada
USER 65534:65534
ENV HOME=/tmp
CMD ["python3", "-s", "-E", "/opt/sembrada/app.py"]
