#!/bin/sh
set -eu
umask 077
password_hash=$(slappasswd -T /run/lab/admin-password)
cat >/tmp/slapd.conf <<EOF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
pidfile /tmp/slapd.pid
argsfile /tmp/slapd.args
modulepath /usr/lib/ldap
moduleload back_mdb
database mdb
maxsize 10485760
suffix "dc=lab,dc=test"
rootdn "cn=admin,dc=lab,dc=test"
rootpw $password_hash
directory /var/lib/ldap
access to attrs=userPassword by anonymous auth by self auth by * none
access to * by * read
EOF
if [ ! -f /var/lib/ldap/data.mdb ]; then
    slapadd -f /tmp/slapd.conf -l /run/lab/directory.ldif
fi
chown -R openldap:openldap /var/lib/ldap
chown openldap:openldap /tmp/slapd.conf
exec slapd -d stats -u openldap -g openldap -f /tmp/slapd.conf -h 'ldap://0.0.0.0:389/'
