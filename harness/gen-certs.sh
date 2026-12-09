#!/usr/bin/env bash
# Generate the SIMULATED PKI for the test harness: a stand-in "Entrust" root CA, server certs for the
# simulated apps / Keycloak / TLS edge, and client certs for the test users alice and bob.
# Test-only material, never committed: run this once before `docker compose up`.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs && cd certs
DAYS=30

openssl req -x509 -newkey rsa:2048 -nodes -days $DAYS -keyout ca.key -out ca.crt \
  -subj "/O=SIMULATED Entrust Test/CN=SIMULATED Entrust Managed Services Root CA" 2>/dev/null

mk() { # name subject extensions
  openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "$2" 2>/dev/null
  printf '%b\n' "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days $DAYS -out "$1.crt" -extfile "$1.ext" 2>/dev/null
}

# Simulated cert-gated apps (one TLS server, behaviour chosen by Host)
APPS="records claims nocors strict cm9 saml oidc kerb session html xml pdf paged ratelimit slow large ie signalr smlogin multi portal renego optcert spnego plain sharepoint webforms xsrf mfasession ping api spa basic digest formlogin handshake proxied"
SAN=$(for a in $APPS; do printf 'DNS:%s.internal.test,' "$a"; done); SAN=${SAN%,}
mk server "/CN=pki-apps.internal.test" "subjectAltName=$SAN\nextendedKeyUsage=serverAuth"
# Keycloak (OIDC provider with X.509 login) and the nginx edge for LibreChat + broker
mk kc   "/CN=sso.internal.test" "subjectAltName=DNS:sso.internal.test\nextendedKeyUsage=serverAuth"
mk edge "/CN=edge.lab.test"     "subjectAltName=DNS:chat.lab.test,DNS:broker.lab.test,DNS:page.lab.test\nextendedKeyUsage=serverAuth"

# Personal client certificates (CN = username); .p12 password is "test"
for u in alice bob; do
  mk "$u" "/O=SIMULATED Org/OU=Staff/CN=$u" "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature"
  openssl pkcs12 -export -inkey "$u.key" -in "$u.crt" -certfile ca.crt -name "$u (sim Entrust)" -out "$u.p12" -passout pass:test
done

# The broker's own workload identity: mTLS client auth to the OAuth server (certificate-bound
# tokens), and a separate key it signs private_key_jwt client assertions with.
mk broker-client "/O=SIMULATED Org/OU=Services/CN=broker.internal.test" "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out broker-jwt.key 2>/dev/null
openssl pkey -in broker-jwt.key -pubout -out broker-jwt.pub 2>/dev/null

# A second certificate for alice (a different role), for apps that want one specific cert
mk alice-ops "/O=SIMULATED Org/OU=Ops/CN=alice" "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature"
openssl pkcs12 -export -inkey alice-ops.key -in alice-ops.crt -certfile ca.crt -name "alice Ops (sim Entrust)" -out alice-ops.p12 -passout pass:test

rm -f ./*.csr ./*.ext
chmod 644 ./*.key ./*.p12   # containers run as other users; these are throwaway test keys
echo "Simulated PKI written to $(pwd)"
