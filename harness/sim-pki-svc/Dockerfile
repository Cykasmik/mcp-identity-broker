# SIMULATED PKI services for the lab: an OCSP responder for the issuing CA (openssl ocsp) and the
# CRL distribution point (busybox httpd). Test-only.
FROM alpine:3
RUN apk add --no-cache openssl busybox-extras
CMD ["sh", "-c", "busybox-extras httpd -f -p 80 -h /www & exec openssl ocsp -index /certs/ca-int/index.txt -port 8080 -rsigner /certs/ocsp.crt -rkey /certs/ocsp.key -CA /certs/int.crt -nmin 5 -ignore_err"]
