#!/bin/sh
# Opens and closes the file on every write, so a scan rarely catches it open.
set -eu
log=${1:?usage: reopen.sh <file>}
while :; do
	echo "$(date +%T) reopen" >>"$log"
	sleep 0.1
done
