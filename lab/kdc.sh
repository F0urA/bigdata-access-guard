#!/bin/sh
set -eu
umask 077
if [ ! -f /var/lib/krb5kdc/principal ]; then
    kdb5_util -r LAB.TEST -P "$(cat /run/lab/kdc-password)" create -s
fi

keytab() {
    directory=$1
    shift
    file="/out/$directory/$directory.keytab"
    [ ! -f "$file" ] || return 0
    tmp="$file.tmp"
    for principal in "$@"; do
        if ! kadmin.local -q "get_principal $principal" | grep -q '^Principal:'; then
            kadmin.local -q "add_principal -randkey $principal"
        fi
        kadmin.local -q "ktadd -norandkey -k $tmp $principal"
    done
    chmod 0440 "$tmp"
    chgrp 1000 "$tmp"
    mv "$tmp" "$file"
}

keytab nn hdfs/namenode.lab.test@LAB.TEST HTTP/namenode.lab.test@LAB.TEST
keytab dn hdfs/datanode.lab.test@LAB.TEST HTTP/datanode.lab.test@LAB.TEST
keytab gateway gateway@LAB.TEST
keytab ranger rangeradmin/ranger.lab.test@LAB.TEST HTTP/ranger.lab.test@LAB.TEST
ln -sf nn.keytab /out/nn/http.keytab
ln -sf dn.keytab /out/dn/http.keytab
exec krb5kdc -n
