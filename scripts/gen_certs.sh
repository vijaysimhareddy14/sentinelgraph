#!/usr/bin/env bash
# Creates a private CA plus broker and client certificates for Kafka mutual TLS.
# Every log shipper / consumer gets its own client cert; revoke one = that sender is cut off.
set -euo pipefail
cd "$(dirname "$0")/../infra/certs"
DAYS=365
openssl req -x509 -newkey rsa:4096 -nodes -keyout ca.key -out ca.crt -days $DAYS -subj "/CN=SentinelGraph CA"
for name in broker client; do
  openssl req -newkey rsa:2048 -nodes -keyout $name.key -out $name.csr -subj "/CN=$name"
  printf "subjectAltName=DNS:localhost,DNS:kafka,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n" > $name.ext
  openssl x509 -req -in $name.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $name.crt -days $DAYS -extfile $name.ext
  rm $name.csr $name.ext
done
openssl pkcs8 -topk8 -nocrypt -in broker.key -out broker.pk8.key
cat broker.crt broker.pk8.key > broker.pem   # Kafka PEM keystore = cert + PKCS#8 key
chmod 600 *.key broker.pem
echo "certs written to infra/certs (never commit *.key)"
