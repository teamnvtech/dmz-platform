# syntax=docker/dockerfile:1
# Backend image for the API, background workers and beat scheduler.
# Build with --build-arg WITH_SCANNERS=true for the scanner worker (adds Nmap).
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY app ./app
# Behind a TLS-intercepting corporate proxy, pass its CA without baking it in:
#   docker build --secret id=ca,src=/path/to/ca.crt ...
RUN --mount=type=secret,id=ca,required=false \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir --prefix=/install .

FROM python:3.13-slim
ARG WITH_SCANNERS=false
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Debian security updates are applied at build time (the slim base image can lag
# behind fixes for OpenSSL, glibc and others), then Nmap for the scanner image.
RUN --mount=type=secret,id=ca,required=false \
    sed -i 's|http://|https://|g' /etc/apt/sources.list.d/debian.sources; \
    CA=""; if [ -f /run/secrets/ca ]; then CA="-o Acquire::https::CAInfo=/run/secrets/ca"; fi; \
    apt-get $CA update && apt-get $CA upgrade -y --no-install-recommends \
    && if [ "$WITH_SCANNERS" = "true" ]; then apt-get $CA install -y --no-install-recommends nmap; fi \
    && rm -rf /var/lib/apt/lists/* \
 && groupadd -r dmz && useradd -r -g dmz -d /app -s /usr/sbin/nologin dmz
COPY --from=build /install /usr/local
WORKDIR /app
COPY alembic.ini ./
COPY alembic ./alembic
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh
USER dmz
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)" || exit 1
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["api"]
