#!/bin/sh
set -eu

cd "$(dirname "$0")"

if [ "${1:-}" != "--force" ] && [ -f rootCA.key ] && [ -f rootCA.crt ] && [ -f server.key ] && [ -f server.crt ]; then
    echo "[*] Certificates already exist in certs/, skipping generation."
    openssl verify -CAfile rootCA.crt server.crt
    exit 0
fi

echo "[*] Generating Root CA and certificates"

cat > ca_ext.cnf <<'EOF'
[req]
distinguished_name = req_dn
x509_extensions = v3_ca
prompt = no

[req_dn]
C = XX
ST = Lab
L = Lab
O = Offensive Systems Lab
OU = Lab Certificate Authority
CN = Offensive Systems Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
EOF

openssl genrsa -out rootCA.key 4096
openssl req -x509 -new -nodes -key rootCA.key -sha256 -days 3650 \
  -out rootCA.crt -config ca_ext.cnf

cat > server_ext.cnf <<'EOF'
[req]
distinguished_name = req_dn
req_extensions = v3_req
prompt = no

[req_dn]
C = XX
ST = Lab
L = Lab
O = Secure Lab Corp
CN = server.lab

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = server.lab
DNS.2 = www.server.lab
DNS.3 = *.server.lab
IP.1 = 10.20.0.10
EOF

openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr -config server_ext.cnf
openssl x509 -req -in server.csr -CA rootCA.crt -CAkey rootCA.key -CAcreateserial \
  -out server.crt -days 825 -sha256 -extensions v3_req -extfile server_ext.cnf

rm -f server.csr ca_ext.cnf server_ext.cnf rootCA.srl
chmod 644 rootCA.crt server.crt server.key
chmod 600 rootCA.key

openssl verify -CAfile rootCA.crt server.crt
