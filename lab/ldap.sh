#!/bin/sh
set -eu
umask 077
directory=/run/ubi148-ldap
config=$directory/slapd.conf
install -d -m 0750 -o root -g openldap "$directory"
install -d -m 0700 -o openldap -g openldap "$directory/runtime"
password_hash=$(slappasswd -T /run/lab/admin-password)
cat >"$config" <<EOF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
pidfile $directory/runtime/slapd.pid
argsfile $directory/runtime/slapd.args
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
    slapadd -f "$config" -l /run/lab/directory.ldif
fi
chown -R openldap:openldap /var/lib/ldap
chgrp openldap "$config"
chmod 0640 "$config"
exec slapd -d stats -u openldap -g openldap -f "$config" -h 'ldap://0.0.0.0:389/'
