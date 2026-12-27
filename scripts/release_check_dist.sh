#!/usr/bin/env bash
# Checks a release folder: exactly the six archives that install.sh and the GitHub action expect,
# plus checksums.txt listing exactly those six, and every SHA-256 matching.
# Usage: bash scripts/release_check_dist.sh <dir> <X.Y.Z>
set -euo pipefail

dir="$1"
version="$2"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::bad version '$version'" >&2; exit 1; }

want=""
for t in linux_amd64.tar.gz linux_arm64.tar.gz darwin_amd64.tar.gz darwin_arm64.tar.gz \
  windows_amd64.zip windows_arm64.zip; do
  want+="vulnfox_${version}_${t}"$'\n'
done
want="$(printf '%s' "$want" | sort)"

got="$(find "$dir" -maxdepth 1 -type f \( -name '*.tar.gz' -o -name '*.zip' \) -exec basename {} \; | sort)"
if [[ "$got" != "$want" ]]; then
  echo "::error::archives in $dir do not match the expected six" >&2
  diff <(echo "$want") <(echo "$got") >&2 || true
  exit 1
fi

[[ -s "$dir/checksums.txt" ]] || { echo "::error::missing checksums.txt" >&2; exit 1; }
listed="$(awk '{ print $2 }' "$dir/checksums.txt" | sed 's/^\*//' | sort)"
if [[ "$listed" != "$want" ]]; then
  echo "::error::checksums.txt does not list exactly the six archives" >&2
  exit 1
fi
if ! awk 'NF != 2 || $1 !~ /^[0-9a-f]{64}$/ { bad = 1 } END { exit bad }' "$dir/checksums.txt"; then
  echo "::error::checksums.txt is not in sha256sum format" >&2
  exit 1
fi

if command -v sha256sum >/dev/null; then
  (cd "$dir" && sha256sum --quiet -c checksums.txt)
else
  (cd "$dir" && shasum -a 256 --quiet -c checksums.txt)
fi
echo "dist ok: 6 archives and checksums.txt for $version"
