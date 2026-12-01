#!/usr/bin/env sh
set -eu

mkdir -p /data /config
chmod 700 /data

cd /opt/device_approval_gateway
exec python3 -m gateway --options /data/options.json --data-dir /data --addon-config-dir /config
