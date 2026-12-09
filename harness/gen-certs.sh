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
APPS="records claims nocors strict cm9 saml oidc kerb session html xml pdf paged ratelimit slow large ie signalr smlogin multi portal renego optcert spnego plain sharepoint webforms xsrf mfasession ping api spa basic digest formlogin handshake proxied oldauth chained"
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

# ---- Stage 6: a two-tier PKI (root -> issuing CA) with revocation (CRL + OCSP) ----------------------
# Root-signed CRL (it revokes nothing) and an issuing CA whose certificates carry CRL and OCSP URLs.
mkdir -p ca-root ca-int && : > ca-root/index.txt && : > ca-int/index.txt
[ -f ca-root/crlnumber ] || echo 1000 > ca-root/crlnumber
[ -f ca-int/crlnumber ] || echo 1000 > ca-int/crlnumber
[ -f ca-int/serial ] || echo 2000 > ca-int/serial
cat > ca-root/ca.cnf <<CNF
[ca]
default_ca = root
[root]
dir = ca-root
database = \$dir/index.txt
crlnumber = \$dir/crlnumber
certificate = ca.crt
private_key = ca.key
default_md = sha256
default_crl_days = 7
default_days = $DAYS
policy = any
unique_subject = no
new_certs_dir = ca-root
serial = ca.srl
copy_extensions = copy
[any]
commonName = supplied
organizationName = optional
organizationalUnitName = optional
CNF
cat > ca-int/ca.cnf <<CNF
[ca]
default_ca = int
[int]
dir = ca-int
database = \$dir/index.txt
crlnumber = \$dir/crlnumber
certificate = int.crt
private_key = int.key
default_md = sha256
default_crl_days = 7
default_days = $DAYS
policy = any
unique_subject = no
new_certs_dir = ca-int
serial = \$dir/serial
copy_extensions = copy
[any]
commonName = supplied
organizationName = optional
organizationalUnitName = optional
CNF
openssl req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/O=SIMULATED Entrust Test/CN=SIMULATED Issuing CA 1" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\ncrlDistributionPoints=URI:http://pki.internal.test/crl/root.crl\n' > int.ext
openssl x509 -req -in int.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days $DAYS -out int.crt -extfile int.ext 2>/dev/null
cat int.crt ca.crt > chain.crt   # trust bundle: issuing CA + root

AIA='crlDistributionPoints=URI:http://pki.internal.test/crl/int.crl\nauthorityInfoAccess=OCSP;URI:http://ocsp.internal.test:8080'
mkint() { # name subject extensions [ec]
  if [ "${4:-}" = ec ]; then openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "$2" 2>/dev/null
  else openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "$2" 2>/dev/null; fi
  printf '%b\n' "$3\n$AIA" > "$1.ext"
  openssl ca -batch -config ca-int/ca.cnf -in "$1.csr" -out "$1.crt" -extfile "$1.ext" -notext 2>/dev/null
}
# People with certificates from the issuing CA: carol (good) and dave (revoked: lost smartcard).
for u in carol dave; do
  mkint "$u" "/O=SIMULATED Org/OU=Staff/CN=$u" "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature"
  openssl pkcs12 -export -inkey "$u.key" -in "$u.crt" -certfile chain.crt -name "$u (sim Issuing CA 1)" -out "$u.p12" -passout pass:test
done
# The broker's SPIFFE identity (X.509-SVID, URI SAN), twice: the workload API rotates it mid-test.
for n in 1 2; do
  mkint "broker-svid-$n" "/O=SIMULATED Org/OU=Workloads/CN=broker-svid" "subjectAltName=URI:spiffe://lab.test/ns/ai/sa/mcp-identity-broker\nextendedKeyUsage=clientAuth\nkeyUsage=digitalSignature" ec
  cat "broker-svid-$n.crt" int.crt > "broker-svid-$n.chain.crt"   # leaf + intermediate, as SPIRE writes it
done
# Gateways (TLS-terminating proxy, PingAccess-style gateway) and an app whose server cert gets revoked.
mkint gateway "/CN=gateway.internal.test" "subjectAltName=DNS:tlsgw.internal.test,DNS:pa.internal.test\nextendedKeyUsage=serverAuth"
mkint revoked "/CN=revoked.internal.test" "subjectAltName=DNS:revoked.internal.test\nextendedKeyUsage=serverAuth"
cat gateway.crt int.crt > gateway.chain.crt; cat revoked.crt int.crt > revoked.chain.crt
# OCSP responder certificate (delegated signing, id-kp-OCSPSigning).
mkint ocsp "/CN=SIMULATED OCSP Responder" "extendedKeyUsage=OCSPSigning\nkeyUsage=digitalSignature"
# Revoke dave's certificate and the revoked app's server certificate; publish both CRLs (DER).
openssl ca -batch -config ca-int/ca.cnf -revoke dave.crt -crl_reason keyCompromise 2>/dev/null
openssl ca -batch -config ca-int/ca.cnf -revoke revoked.crt -crl_reason keyCompromise 2>/dev/null
openssl ca -batch -config ca-int/ca.cnf -gencrl -out int.crl.pem 2>/dev/null
openssl ca -batch -config ca-root/ca.cnf -gencrl -out root.crl.pem 2>/dev/null
mkdir -p crl && openssl crl -in int.crl.pem -outform DER -out crl/int.crl && openssl crl -in root.crl.pem -outform DER -out crl/root.crl

rm -f ./*.csr ./*.ext
chmod 644 ./*.key ./*.p12   # containers run as other users; these are throwaway test keys
echo "Simulated PKI written to $(pwd)"
