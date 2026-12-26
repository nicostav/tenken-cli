#!/bin/sh
# Prints the CHANGELOG.md section for one release, for use as the GitHub
# release body. Usage: scripts/release-notes.sh <version> [changelog]
#
# <version> is the tag without its leading "v" (v1.2.3 -> 1.2.3) and must
# match a "## [1.2.3] - date" heading. Fails if the section is missing or
# empty, so a release is never published without notes.
set -eu

version="${1:?usage: release-notes.sh <version> [changelog]}"
file="${2:-CHANGELOG.md}"

notes=$(awk -v ver="$version" '
	/^## \[/ {
		if (found) exit
		if (index($0, "## [" ver "]") == 1) { found = 1; next }
	}
	found { print }
' "$file")

if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	echo "release-notes: no entries for [$version] in $file" >&2
	echo "release-notes: move the Unreleased entries under a '## [$version] - YYYY-MM-DD' heading before tagging" >&2
	exit 1
fi

printf '%s\n' "$notes"
