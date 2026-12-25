#!/bin/sh
# Tests for install.sh against a local fake release (file:// URLs): no network, no GitHub.
#   sh scripts/install_test.sh            # with a fake binary
#   sh scripts/install_test.sh dist       # with the real archives of `goreleaser release --snapshot`
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; esac
case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; aarch64 | arm64) arch=arm64 ;; esac

pass=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
die() { printf 'FAIL %s\n' "$1"; exit 1; }

sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

rel="$work/release"
mkdir -p "$rel"
if [ "${1:-}" = "dist" ]; then
	# Real snapshot archives: take the version from the archive names.
	src="$root/dist"
	set -- "$src"/vulnfox_*_"${os}_${arch}".tar.gz
	[ -f "$1" ] || die "no snapshot archive for $os/$arch in dist/"
	archive=${1##*/}
	version=${archive#vulnfox_}
	version=${version%_"${os}_${arch}".tar.gz}
	cp "$src/$archive" "$src/checksums.txt" "$rel/"
else
	version=9.9.9
	archive="vulnfox_${version}_${os}_${arch}.tar.gz"
	mkdir "$work/pkg"
	printf '#!/bin/sh\necho "vulnfox %s (fake)"\n' "$version" >"$work/pkg/vulnfox"
	chmod +x "$work/pkg/vulnfox"
	cp "$root/LICENSE" "$root/README.md" "$work/pkg/"
	(cd "$work/pkg" && tar -czf "$rel/$archive" vulnfox LICENSE README.md)
	(cd "$rel" && sha "$archive" >checksums.txt)
fi

run() { # run <install dir> [env...]; output in $work/out
	d=$1
	shift
	env HOME="$work/home" VULNFOX_VERSION="$version" VULNFOX_DOWNLOAD_URL="file://$rel" \
		VULNFOX_INSTALL_DIR="$d" "$@" sh "$root/install.sh" >"$work/out" 2>&1
}

# 1. Installs, checks the checksum and the binary runs.
run "$work/bin" || { cat "$work/out"; die "install"; }
"$work/bin/vulnfox" version | grep -q "$version" || die "installed binary runs"
grep -q "Installed $work/bin/vulnfox" "$work/out" || die "reports the path"
grep -q "Add $work/bin to your PATH" "$work/out" || die "PATH hint"
ok "installs $archive and the binary runs"

# 2. Reinstalling over an existing binary works.
run "$work/bin" || die "reinstall"
ok "reinstalls over an existing binary"

# 3. Default directory without VULNFOX_INSTALL_DIR: ~/.local/bin when /usr/local/bin is not writable.
if [ ! -w /usr/local/bin ]; then
	env HOME="$work/home" VULNFOX_VERSION="$version" VULNFOX_DOWNLOAD_URL="file://$rel" \
		sh "$root/install.sh" >"$work/out" 2>&1 || { cat "$work/out"; die "default dir"; }
	[ -x "$work/home/.local/bin/vulnfox" ] || die "installs to ~/.local/bin"
	ok "defaults to ~/.local/bin"
fi

# 4. A wrong checksum stops before installing.
cp -R "$rel" "$work/bad"
printf 'garbage' >>"$work/bad/$archive"
if env HOME="$work/home" VULNFOX_VERSION="$version" VULNFOX_DOWNLOAD_URL="file://$work/bad" \
	VULNFOX_INSTALL_DIR="$work/bin2" sh "$root/install.sh" >"$work/out" 2>&1; then
	die "accepted a bad checksum"
fi
grep -q "checksum mismatch" "$work/out" || die "says checksum mismatch"
[ ! -e "$work/bin2/vulnfox" ] || die "installed after a bad checksum"
ok "refuses a corrupted archive"

# 5. An archive missing from checksums.txt is refused.
: >"$work/bad/checksums.txt"
if env HOME="$work/home" VULNFOX_VERSION="$version" VULNFOX_DOWNLOAD_URL="file://$work/bad" \
	VULNFOX_INSTALL_DIR="$work/bin2" sh "$root/install.sh" >"$work/out" 2>&1; then
	die "accepted an archive without checksum"
fi
grep -q "not listed in checksums.txt" "$work/out" || die "says not listed"
ok "refuses an archive missing from checksums.txt"

# 6. A version that does not exist fails with the URL.
if env HOME="$work/home" VULNFOX_VERSION=0.0.0 VULNFOX_DOWNLOAD_URL="file://$rel" \
	VULNFOX_INSTALL_DIR="$work/bin2" sh "$root/install.sh" >"$work/out" 2>&1; then
	die "installed a missing version"
fi
grep -q "could not download" "$work/out" || die "says could not download"
ok "fails clearly on a missing version"

# 7. Garbage in VULNFOX_VERSION is rejected before any download.
if env HOME="$work/home" VULNFOX_VERSION='1.0/../../x' VULNFOX_INSTALL_DIR="$work/bin2" \
	sh "$root/install.sh" >"$work/out" 2>&1; then
	die "accepted an invalid version"
fi
grep -q "invalid version" "$work/out" || die "says invalid version"
ok "rejects an invalid version"

printf '%d passed\n' "$pass"
