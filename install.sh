#!/bin/sh
# Installs the VulnFox CLI (vulnfox) from the GitHub Releases of vulnfox-ai/cli.
#
#   curl -fsSL https://raw.githubusercontent.com/vulnfox-ai/cli/main/install.sh | sh
#
# Linux and macOS, amd64 and arm64. It downloads the archive for this machine and the release's
# checksums.txt, checks the SHA-256 and copies `vulnfox` to the install directory. It never uses
# sudo and runs nothing it downloads.
#
# Environment:
#   VULNFOX_VERSION      version to install, e.g. 0.5.0 (default: the latest release)
#   VULNFOX_INSTALL_DIR  where to put the binary (default: /usr/local/bin when writable,
#                        otherwise ~/.local/bin)
#   VULNFOX_DOWNLOAD_URL base URL of the release files (default: the GitHub release of the
#                        version); for mirrors and tests
set -eu

REPO="vulnfox-ai/cli"

say() { printf '%s\n' "$*" >&2; }
fail() {
	say "vulnfox install: $*"
	exit 1
}

fetch() { # fetch <url> <file>
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --proto '=https,file' -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		fail "needs curl or wget"
	fi
}

latest_version() {
	# The /releases/latest page redirects to /releases/tag/vX.Y.Z: no API call, no rate limit.
	command -v curl >/dev/null 2>&1 || fail "set VULNFOX_VERSION (finding the latest release needs curl)"
	url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") ||
		fail "could not reach GitHub to find the latest release"
	tag=${url##*/}
	case "$tag" in
	v[0-9]*) printf '%s\n' "${tag#v}" ;;
	*) fail "no release found at https://github.com/$REPO/releases" ;;
	esac
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	else
		fail "needs sha256sum or shasum to check the download"
	fi
}

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) fail "unsupported system $(uname -s): download the binary from https://github.com/$REPO/releases" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) fail "unsupported architecture $(uname -m): build it with 'go install github.com/$REPO/cmd/vulnfox@latest'" ;;
esac

version=${VULNFOX_VERSION:-}
[ -n "$version" ] || version=$(latest_version)
version=${version#v}
case "$version" in
*[!0-9A-Za-z.-]* | "") fail "invalid version '$version'" ;;
esac

base=${VULNFOX_DOWNLOAD_URL:-"https://github.com/$REPO/releases/download/v$version"}
archive="vulnfox_${version}_${os}_${arch}.tar.gz"

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t vulnfox)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading vulnfox $version for $os/$arch"
fetch "$base/$archive" "$tmp/$archive" || fail "could not download $base/$archive"
fetch "$base/checksums.txt" "$tmp/checksums.txt" || fail "could not download $base/checksums.txt"

want=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/checksums.txt")
[ -n "$want" ] || fail "$archive is not listed in checksums.txt"
got=$(sha256 "$tmp/$archive")
[ "$got" = "$want" ] || fail "checksum mismatch for $archive (expected $want, got $got)"

tar -xzf "$tmp/$archive" -C "$tmp" vulnfox || fail "vulnfox not found in $archive"

dir=${VULNFOX_INSTALL_DIR:-}
if [ -z "$dir" ]; then
	if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
		dir=/usr/local/bin
	else
		dir="$HOME/.local/bin"
	fi
fi
mkdir -p "$dir" || fail "could not create $dir"
# Copy next to the target and rename, so a running vulnfox is never half overwritten.
if ! { cp "$tmp/vulnfox" "$dir/.vulnfox.new" && chmod 0755 "$dir/.vulnfox.new" &&
	mv -f "$dir/.vulnfox.new" "$dir/vulnfox"; }; then
	rm -f "$dir/.vulnfox.new"
	fail "could not write $dir/vulnfox (set VULNFOX_INSTALL_DIR)"
fi

say "Installed $dir/vulnfox ($("$dir/vulnfox" version 2>/dev/null || echo "vulnfox $version"))"
case ":$PATH:" in
*":$dir:"*) ;;
*) say "Add $dir to your PATH, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
say "Next: vulnfox auth login   (create the key at https://vulnfox.ai/app/)"
