#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ -n "${COMPOSE_CLI:-}" ]; then
    compose() { "$COMPOSE_CLI" -f compose.hdfs.yaml "$@"; }
else
    compose() { docker compose -f compose.hdfs.yaml "$@"; }
fi

compose exec -T -e "LAB_LARGE=${LAB_LARGE:-0}" namenode sh -s <<'HDFS'
set -eu
export PATH="${HADOOP_HOME:-/opt/hadoop}/bin:$PATH"
export KRB5CCNAME="FILE:/tmp/seed-ubi148-$$"
trap kdestroy EXIT
kinit -kt /lab/keys/nn.keytab hdfs/namenode.lab.test@LAB.TEST
hdfs dfsadmin -safemode wait
hdfs dfsadmin -report
hdfs groups petrov sidorova
hdfs dfs -mkdir -p /data/marts/sales /data/marts/hr
hdfs dfs -chmod 711 /data /data/marts
hdfs dfs -chgrp analysts /data/marts/sales
hdfs dfs -chgrp pdn_operators /data/marts/hr
hdfs dfs -chmod 750 /data/marts/sales /data/marts/hr
if ! hdfs dfs -test -e /data/marts/hr/private.txt; then
    printf 'ubi148 synthetic hr fixture\n' | hdfs dfs -put - /data/marts/hr/private.txt
fi
hdfs dfs -chgrp pdn_operators /data/marts/hr/private.txt
hdfs dfs -chmod 640 /data/marts/hr/private.txt
hdfs dfs -mkdir -p /data/marts/sales/incoming
hdfs dfs -chgrp pdn_operators /data/marts/sales/incoming
hdfs dfs -chmod 750 /data/marts/sales/incoming
if ! hdfs dfs -test -e /data/marts/sales/report.txt; then
    printf 'ubi148 synthetic sales fixture\n' | hdfs dfs -put - /data/marts/sales/report.txt
fi
hdfs dfs -chgrp analysts /data/marts/sales/report.txt
hdfs dfs -chmod 640 /data/marts/sales/report.txt
if ! hdfs dfs -test -e /data/marts/sales/policy-check.txt; then
    printf 'ubi148 synthetic sales fixture\n' | hdfs dfs -put - /data/marts/sales/policy-check.txt
fi
hdfs dfs -chgrp analysts /data/marts/sales/policy-check.txt
hdfs dfs -chmod 640 /data/marts/sales/policy-check.txt
if [ "$LAB_LARGE" = 1 ]; then
    if ! hdfs dfs -test -e /data/marts/sales/large.bin; then
        dd if=/dev/zero bs=1M count=320 status=none | hdfs dfs -put - /data/marts/sales/large.bin
    fi
    hdfs dfs -chgrp analysts /data/marts/sales/large.bin
    hdfs dfs -chmod 640 /data/marts/sales/large.bin
fi
HDFS
