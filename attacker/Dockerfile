FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-dev \
    python3-scapy \
    python3-requests \
    nmap \
    gcc \
    libnetfilter-queue-dev \
    iptables \
    iproute2 \
    iputils-ping \
    && pip3 install --no-cache-dir --break-system-packages NetfilterQueue \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint-route.sh /entrypoint-route.sh
RUN chmod +x /entrypoint-route.sh

WORKDIR /workspace

ENTRYPOINT ["/entrypoint-route.sh"]
CMD ["sleep", "infinity"]
