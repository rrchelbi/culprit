#!/bin/sh
# Prints the CHANGELOG.md section of a release, the text under "## [<tag>]"
# up to the next "## " heading. Fails if the section is missing or empty, so
# a tag cannot be released without notes.
set -eu
tag=${1:?usage: release-notes.sh <tag>}
changelog=${2:-CHANGELOG.md}

notes=$(awk -v heading="## [$tag]" '
	index($0, heading) == 1 { found = 1; next }
	found && /^## / { exit }
	found { print }
' "$changelog")

# Trim blank lines at both ends.
notes=$(printf '%s\n' "$notes" | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}')

if [ -z "$notes" ]; then
	echo "release-notes.sh: no section for $tag in $changelog" >&2
	exit 1
fi
printf '%s\n' "$notes"
