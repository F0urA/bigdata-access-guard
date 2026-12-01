#!/bin/sh
set -eu
exec sh "$(dirname "$0")/lab/deploy-pattern.sh" "$@"
