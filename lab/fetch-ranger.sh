#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
root=${RANGER_ARTIFACTS_DIR:-state/ranger-artifacts}
mkdir -p "$root"
cd "$root"

base=https://archive.apache.org/dist/ranger/2.7.0
case "${1:-}" in
    '') set -- services/admin/ranger-2.7.0-admin.tar.gz ;;
    --runtime) set -- ;;
    *) printf 'Использование: %s [--runtime]\n' "$0" >&2; exit 2 ;;
esac
set -- "$@" services/usersync/ranger-2.7.0-usersync.tar.gz plugins/hdfs/ranger-2.7.0-hdfs-plugin.tar.gz
for path do
    name=${path##*/}
    if [ ! -f "$name" ]; then
        curl --fail --silent --show-error --location --retry 2 -o "$name.part" "$base/$path"
        mv "$name.part" "$name"
    fi
    curl --fail --silent --show-error --location --retry 2 -o "$name.sha512" "$base/$path.sha512"
    sha512sum -c "$name.sha512"
done
