#!/bin/sh
# Keeps the file open and appends a line every 100 ms. The counter avoids
# $(date), whose subshell would inherit the descriptor and show up as a writer.
set -eu
log=${1:?usage: steady.sh <file>}
exec 3>>"$log"
i=0
while :; do
	i=$((i + 1))
	echo "steady line $i" >&3
	sleep 0.1
done
