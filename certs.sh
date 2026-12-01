#!/bin/sh
# Root CA, certificates for nodes A-F, and a fake CA with the same name for the attack demo.
set -e
cd "$(dirname "$0")"
rm -rf certs
mkdir certs
cd certs

openssl req -x509 -newkey rsa:2048 -noenc -days 365 -subj "/CN=Lab Root CA" -keyout root.key -out root.crt 2>/dev/null
openssl req -x509 -newkey rsa:2048 -noenc -days 365 -subj "/CN=Lab Root CA" -keyout fake-root.key -out fake-root.crt 2>/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out fake.key 2>/dev/null

for node in A B C D E F; do
  openssl req -new -newkey rsa:2048 -noenc -subj "/CN=$node" -keyout "$node.key" -out "$node.csr" 2>/dev/null
  openssl x509 -req -in "$node.csr" -CA root.crt -CAkey root.key -days 365 -out "$node.crt" 2>/dev/null
  openssl req -new -key fake.key -subj "/CN=$node" -out "fake-$node.csr"
  openssl x509 -req -in "fake-$node.csr" -CA fake-root.crt -CAkey fake-root.key -days 365 -out "fake-$node.crt" 2>/dev/null
  rm "$node.csr" "fake-$node.csr"
done

echo "certs/: Lab Root CA, nodes A-F signed by it, fake CA + forged certificates fake-A...fake-F"
