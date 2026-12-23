FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    python3 \
    python3-requests \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt

COPY client/entrypoint.sh /entrypoint.sh
COPY entrypoint-route.sh /entrypoint-route.sh
RUN chmod +x /entrypoint-route.sh /entrypoint.sh

WORKDIR /workspace

ENTRYPOINT ["/entrypoint-route.sh", "/entrypoint.sh"]
CMD ["sleep", "infinity"]
