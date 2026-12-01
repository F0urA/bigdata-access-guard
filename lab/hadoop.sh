#!/bin/sh
set -eu
export PATH="${HADOOP_HOME:-/opt/hadoop}/bin:$PATH"
daemon=$1
[ "$daemon" = namenode ] || [ "$daemon" = datanode ]
if [ "$daemon" = namenode ] && [ -f /lab/ranger-plugin/enabled ]; then
    export HADOOP_CLASSPATH="/lab/ranger-plugin/lib/*${HADOOP_CLASSPATH:+:$HADOOP_CLASSPATH}"
fi
if [ "$daemon" = namenode ] && [ ! -f /lab/data/current/VERSION ]; then
    hdfs namenode -format -nonInteractive
fi
exec hdfs "$daemon"
