#!/bin/sh
set -e
if [ ! -f /var/lib/krb5kdc/principal ]; then
  kdb5_util create -s -r LAB.TEST -P sim-master-NOT-SECRET >/dev/null
  kadmin.local -q "addprinc -pw alice-krb-lab alice" >/dev/null
  kadmin.local -q "addprinc -pw bob-krb-lab bob" >/dev/null
  kadmin.local -q "addprinc -randkey HTTP/spnego.internal.test" >/dev/null
  kadmin.local -q "ktadd -k /etc/apache2/http.keytab HTTP/spnego.internal.test" >/dev/null
  chown www-data /etc/apache2/http.keytab
fi
krb5kdc
echo "sim-kerberos: KDC for LAB.TEST up; SPNEGO site on https://spnego.internal.test"
exec apache2ctl -D FOREGROUND
