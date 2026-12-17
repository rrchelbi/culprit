#!/bin/sh
# Appends a line every 100 ms. After the first second it rotates its own log
# as logrotate does without copytruncate: renamed to .1, a new empty one in
# its place. It keeps writing to the old one until sent SIGHUP, which makes
# it reopen the log, like most daemons.
set -eu
log=${1:?usage: rotated.sh <file>}
trap 'exec 3>>"$log"' HUP
exec 3>>"$log"
i=0
while :; do
	i=$((i + 1))
	echo "rotated line $i" >&3
	if [ "$i" -eq 10 ]; then
		mv -- "$log" "$log.1"
		: >"$log"
	fi
	sleep 0.1
done
