FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    python3 \
    python3-flask \
    gunicorn \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY server/app.py /app/app.py
COPY server/nginx.conf /etc/nginx/nginx.conf
COPY server/entrypoint.sh /entrypoint.sh
COPY entrypoint-route.sh /entrypoint-route.sh
RUN chmod +x /entrypoint-route.sh /entrypoint.sh

EXPOSE 80 443

ENTRYPOINT ["/entrypoint-route.sh"]
CMD ["/entrypoint.sh"]
