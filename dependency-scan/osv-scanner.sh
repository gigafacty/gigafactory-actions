#!/usr/bin/env bash
# The pinned OSV-Scanner on a developer's machine or a CI runner, as a binary:
# the release checked against its published checksum, cached under
# the user's cache folder. Prints the binary's path. The dependency-scan action
# installs it (action.yaml beside this file).
#
# Usage: osv-scanner.sh
set -euo pipefail

VERSION=2.7.0

# The release's own checksums (osv-scanner_SHA256SUMS), per platform.
# A case, not an associative array: macOS ships bash 3.2.
checksum() {
  case $1 in
    darwin_arm64) echo d4926ef8da134332543be276dff157e4c170f99ad91fc48e89448a8816bdf70b ;;
    darwin_amd64) echo e82c5df7ab0a42dff29a1cd0660711447b56b4c0483ff66ad8634df10fd81a45 ;;
    linux_arm64) echo 4061ef4c021ed3c47f203b818f337e351336cc5cd67c0274fc36bd1dfc728dd7 ;;
    linux_amd64) echo 160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b ;;
  esac
}

platform() {
  local os arch
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  arch=$(uname -m)
  case $arch in
    aarch64 | arm64) arch=arm64 ;;
    x86_64) arch=amd64 ;;
  esac
  echo "${os}_${arch}"
}

plat=$(platform)
sum=$(checksum "$plat")
[[ -n $sum ]] || { echo "osv-scanner: no pinned release for $plat" >&2; exit 2; }
dir="${XDG_CACHE_HOME:-$HOME/.cache}/osv-scanner/$VERSION-$plat"
# Downloaded to a name of its own, checked, then renamed into place: two jobs filling the cache at once each
# write their own file, and the cache only ever holds a whole, checked binary.
if [[ ! -x $dir/osv-scanner ]]; then
  mkdir -p "$dir"
  download=$(mktemp "$dir/download.XXXXXX")
  trap 'rm -f "$download"' EXIT
  curl -fsSL -o "$download" "https://github.com/google/osv-scanner/releases/download/v$VERSION/osv-scanner_$plat"
  echo "$sum  $download" | shasum -a 256 -c - >/dev/null ||
    { echo "osv-scanner: the download does not match its checksum" >&2; exit 1; }
  chmod +x "$download"
  mv -f "$download" "$dir/osv-scanner"
fi
echo "$dir/osv-scanner"
