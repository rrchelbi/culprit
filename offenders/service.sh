#!/bin/sh
# Runs steady.sh as a systemd user service with Restart=always, so killing it
# only brings it back.
set -eu
log=$(realpath "${1:?usage: service.sh <file>}")
name=${WHYFILE_OFFENDER:-whyfile-offender}
here=$(dirname "$(realpath "$0")")
systemd-run --user --unit "$name" -p Restart=always "$here/steady.sh" "$log"
echo "Stop it with: systemctl --user stop $name"
