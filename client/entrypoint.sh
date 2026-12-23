#!/usr/bin/env bash
set -euo pipefail

# Point DNS directly at the LAN DNS server (10.20.0.50) so every query traverses eth0
echo "nameserver 10.20.0.50" > /etc/resolv.conf
echo "[*] Configured client DNS -> 10.20.0.50"  

if [ -f /certs/rootCA.crt ]; then
    cp /certs/rootCA.crt /usr/local/share/ca-certificates/lab-rootCA.crt
    update-ca-certificates >/dev/null 2>&1
    echo "[*] Installed Root CA into client trust store."
fi

exec "$@"
