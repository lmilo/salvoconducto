# schemathesis (MIT) sobre python slim por digest.
FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG VERSION=4.35.3
RUN pip install --no-cache-dir "schemathesis==${VERSION}" \
 && find /usr/local -name '__pycache__' -prune -o -type f -name '*.pyc' -print >/dev/null
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["schemathesis"]
