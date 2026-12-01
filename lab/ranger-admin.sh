#!/bin/bash
set -euo pipefail
cd "$RANGER_HOME/admin"
if [ ! -f "$RANGER_HOME/.setupDone" ]; then
    cp /run/lab/install.properties install.properties
    # Установщик поставщика выводит адреса и реквизиты JDBC в JISQL.
    ./setup.sh 2>&1 | sed -E '/\[JISQL\]/d'
    touch "$RANGER_HOME/.setupDone"
fi
python3 /lab/ranger-kerberos.py ews/webapp/WEB-INF/classes/conf/ranger-admin-site.xml
./ews/ranger-admin-services.sh start
pid=$(pgrep -f '[o]rg.apache.ranger.server.tomcat.EmbeddedServer')
exec tail --pid="$pid" -f /dev/null
