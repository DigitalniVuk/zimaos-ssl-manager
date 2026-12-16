# syntax=docker/dockerfile:1

FROM goacme/lego:latest AS lego

FROM caddy:2-alpine AS caddy

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    CONFIG_DIR=/config \
    CERTS_DIR=/certs \
    ZIMAOS_SSL_DIR=/host/zimaos-ssl \
    ZIMAOS_APPS_DIR=/host/zimaos-apps \
    LEGO_BIN=/usr/local/bin/lego \
    CADDY_BIN=/usr/local/bin/caddy \
    APP_PORT=8780

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=lego /lego /usr/local/bin/lego
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy
RUN chmod 0755 /usr/local/bin/lego /usr/local/bin/caddy

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN mkdir -p /config /certs

ARG APP_VERSION=1.0.0
ARG GIT_SHA=dev

ENV APP_VERSION=${APP_VERSION} \
    GIT_SHA=${GIT_SHA}

LABEL org.opencontainers.image.source="https://github.com/DigitalniVuk/zimaos-ssl-manager" \
      org.opencontainers.image.url="https://github.com/DigitalniVuk/zimaos-ssl-manager" \
      org.opencontainers.image.title="ZimaOS SSL Manager" \
      org.opencontainers.image.description="All-in-one Let's Encrypt ACME wildcard certificate manager, ZimaOS system SSL sync, and Caddy v2 HTTPS reverse proxy with Web UI" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.authors="DigitalniVuk" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}"

EXPOSE 8780 80 443

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8780/api/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8780"]
