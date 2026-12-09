# SIMULATED Windows-integrated-auth app: an MIT Kerberos KDC (stand-in for Active Directory)
# and an Apache site protected by SPNEGO (mod_auth_gssapi), the way IIS does "Negotiate".
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      krb5-kdc krb5-admin-server apache2 libapache2-mod-auth-gssapi ca-certificates && rm -rf /var/lib/apt/lists/*
COPY krb5.conf /etc/krb5.conf
COPY site.conf /etc/apache2/sites-available/spnego.conf
COPY search.cgi /usr/lib/cgi-bin/search.cgi
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /usr/lib/cgi-bin/search.cgi /entrypoint.sh && a2enmod ssl headers cgid auth_gssapi rewrite >/dev/null \
 && a2dissite 000-default >/dev/null && a2ensite spnego >/dev/null
CMD ["/entrypoint.sh"]
