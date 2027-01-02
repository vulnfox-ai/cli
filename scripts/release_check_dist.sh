#!/usr/bin/env bash
# Checks a release folder: exactly the six archives that install.sh and the GitHub action expect
# plus checksums.txt, and nothing else (any other file, folder or link, whatever its name, is
# wrong contents); checksums.txt lists exactly those six, and every SHA-256 matches.
# Usage: bash scripts/release_check_dist.sh <dir> <X.Y.Z>
# Exit codes: 0 ok; 1 the contents are wrong; 2 could not check here (bad usage, a missing tool,
# an unreadable folder). release_verify.sh and release.yml tell 1 from 2.
set -euo pipefail

cannot() { echo "::error::release_check_dist.sh could not check: $*" >&2; exit 2; }
[[ $# -eq 2 ]] || cannot "usage: $0 <dir> <X.Y.Z>"
dir="$1"
version="$2"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || cannot "bad version '$version'"
for tool in find basename sort awk sed; do
  command -v "$tool" >/dev/null || cannot "$tool is not installed"
done
if command -v sha256sum >/dev/null; then
  check=(sha256sum --quiet -c checksums.txt)
elif command -v shasum >/dev/null; then
  check=(shasum -a 256 --quiet -c checksums.txt)
else
  cannot "neither sha256sum nor shasum is installed"
fi
[[ -d "$dir" && -r "$dir" && -x "$dir" ]] || cannot "$dir is not a readable folder"

want=""
for t in linux_amd64.tar.gz linux_arm64.tar.gz darwin_amd64.tar.gz darwin_arm64.tar.gz \
  windows_amd64.zip windows_arm64.zip; do
  want+="vulnfox_${version}_${t}"$'\n'
done
want="$(printf '%s' "$want" | sort)"

# Every entry of the folder, with no filter on the name: an extra install.sh, README.txt or
# binary must fail here, not slip past a check that only looks at archives.
all="$(printf '%s\n%s' "$want" checksums.txt | sort)"
got="$(find "$dir" -mindepth 1 -maxdepth 1 -exec basename {} \; | sort)" ||
  cannot "could not list $dir"
if [[ "$got" != "$all" ]]; then
  echo "::error::$dir must hold exactly the six archives and checksums.txt, nothing else" >&2
  diff <(echo "$all") <(echo "$got") >&2 || true
  exit 1
fi
notfile="$(find "$dir" -mindepth 1 -maxdepth 1 ! -type f -exec basename {} \;)" ||
  cannot "could not list $dir"
if [[ -n "$notfile" ]]; then
  echo "::error::not regular files in $dir: $notfile" >&2
  exit 1
fi

[[ -s "$dir/checksums.txt" ]] || { echo "::error::missing checksums.txt" >&2; exit 1; }
[[ -r "$dir/checksums.txt" ]] || cannot "$dir/checksums.txt is not readable"
for f in $want; do
  [[ -r "$dir/$f" ]] || cannot "$dir/$f is not readable"
done
listed="$(awk '{ print $2 }' "$dir/checksums.txt" | sed 's/^\*//' | sort)"
if [[ "$listed" != "$want" ]]; then
  echo "::error::checksums.txt does not list exactly the six archives" >&2
  exit 1
fi
if ! awk 'NF != 2 || $1 !~ /^[0-9a-f]{64}$/ { bad = 1 } END { exit bad }' "$dir/checksums.txt"; then
  echo "::error::checksums.txt is not in sha256sum format" >&2
  exit 1
fi

# Explicit: Bash 3.2 (macOS) does not stop under set -e when a ( ... ) subshell fails.
if ! (cd "$dir" && "${check[@]}"); then
  echo "::error::an archive in $dir does not match its SHA-256 in checksums.txt" >&2
  exit 1
fi
echo "dist ok: 6 archives and checksums.txt for $version, nothing else"
