#!/bin/sh
set -e
if [ -n "${ROUTER_IP:-}" ]; then
  ip route replace default via "$ROUTER_IP"
  echo "[entrypoint] default route -> $ROUTER_IP"
fi
exec "$@"