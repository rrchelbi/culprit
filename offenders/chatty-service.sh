#!/bin/sh
# Runs a system service that prints long lines to the journal, so it is the
# one logging most. Needs root.
set -eu
name=${FESSUP_OFFENDER:-fessup-offender}
line=$(printf 'chatty service %.0s' $(seq 12))
systemd-run --collect --unit "$name" sh -c "while :; do echo '$line'; sleep 0.01; done"
echo "Stop it with: systemctl stop $name"
