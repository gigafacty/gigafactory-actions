#!/usr/bin/env bash
# Checks every pinned dependency in the repo against the advisories known today:
# OSV-Scanner on every lockfile, which asks osv.dev (CVEs and malicious-package
# records), and govulncheck on every Go module, which also covers the Go
# standard library and says whether the code calls the affected function.
# dependency_scan_report.py turns both into one result, and its exit status is
# the scan's: 0 clean, 1 findings, 2 the scan could not run.
#
# Every run checks the whole dependency list, not only what a change touches,
# since a version pinned long ago can become known-bad at any time. The only
# exceptions are the entries in osv-scanner.toml at the repo root, and the
# paths the caller excludes: code nothing installs or ships, such as test
# fixtures, or a manifest another lockfile pins.
#
# Usage: dependency-scan.sh <output-dir> [--exclude <git glob pathspec>]...
#          [dependency_scan_report.py options]
#        (from the repo root, with osv-scanner, govulncheck, go and jq on PATH)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:?usage: dependency-scan.sh <output-dir> [--exclude <pathspec>]... [report options]}"
shift
CONFIG=osv-scanner.toml

die() {
  echo "dependency-scan: $*" >&2
  exit 2
}

excluded=()
report_extra=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --exclude)
      [ "$#" -ge 2 ] || die "--exclude needs a pathspec"
      excluded+=(":(exclude,glob)$2")
      shift 2
      ;;
    *)
      report_extra+=("$1")
      shift
      ;;
  esac
done

[ -f "$CONFIG" ] || die "$CONFIG is missing at the repo root"
mkdir -p "$OUT"

# Every lockfile type OSV-Scanner reads, so a new project of any of these kinds
# is checked without a change here.
lockfiles=()
while IFS= read -r f; do lockfiles+=("$f"); done < <(
  git ls-files -- ':(glob)**/package-lock.json' ':(glob)**/yarn.lock' ':(glob)**/pnpm-lock.yaml' \
    ':(glob)**/go.mod' ':(glob)**/uv.lock' ':(glob)**/poetry.lock' ':(glob)**/requirements.txt' \
    ':(glob)**/Cargo.lock' ':(glob)**/Gemfile.lock' ${excluded[@]+"${excluded[@]}"}
)
[ "${#lockfiles[@]}" -gt 0 ] || die "no lockfiles found"

has_lockfile() {
  local l
  for l in "$@"; do [ ! -f "$l" ] || return 0; done
  return 1
}

has_npm_lockfile() { has_lockfile "$1/package-lock.json" "$1/yarn.lock" "$1/pnpm-lock.yaml"; }

# A workspace member is pinned by the lockfile above it that has it as a package.
in_locked_workspace() {
  local dir="$1" root="$1"
  while [ "$root" != . ]; do
    root="$(dirname "$root")"
    [ -f "$root/package-lock.json" ] || continue
    jq -e --arg member "${dir#"$root"/}" '.packages | has($member)' "$root/package-lock.json" >/dev/null && return 0
  done
  return 1
}

# OSV-Scanner reads only lockfiles, so a manifest without one would go unchecked.
unlocked=()
while IFS= read -r m; do
  d="$(dirname "$m")"
  case "${m##*/}" in
    package.json)
      jq -e '[.dependencies, .devDependencies, .optionalDependencies, .peerDependencies] | map(. // {} | length) | add > 0' \
        "$m" >/dev/null || continue
      has_npm_lockfile "$d" || in_locked_workspace "$d" || unlocked+=("$m")
      ;;
    pyproject.toml)
      has_lockfile "$d/uv.lock" "$d/poetry.lock" || unlocked+=("$m")
      ;;
  esac
done < <(git ls-files -- ':(glob)**/package.json' ':(glob)**/pyproject.toml' ${excluded[@]+"${excluded[@]}"})
if [ "${#unlocked[@]}" -gt 0 ]; then
  printf 'dependency-scan: %s has no lockfile to scan; commit one\n' "${unlocked[@]}" >&2
  exit 2
fi

osv_args=()
gomods=()
report_args=(--config "$CONFIG" --osv "$OUT/osv.json")
for f in "${lockfiles[@]}"; do
  osv_args+=(-L "$f")
  report_args+=(--lockfile "$f")
  [ "${f##*/}" != go.mod ] || gomods+=("$f")
done

# Exit 1 means findings, which the report reads from the JSON. govulncheck
# says whether the code calls each Go finding, so OSV-Scanner's own Go call
# analysis, which only drops uncalled ones, would add a minute or more per run.
rc=0
osv-scanner scan --config "$CONFIG" --format json --no-call-analysis=go "${osv_args[@]}" >"$OUT/osv.json" || rc=$?
[ "$rc" -le 1 ] || die "osv-scanner failed with exit $rc"

# The Go a module's toolchain line names, else its go line: what setup-go
# installs to build it, so the standard library checked is the one it ships.
# A go line without a patch number names no release, so its .0 release stands in.
module_go() {
  local v
  v="$(awk '$1 == "toolchain" { print $2; exit }' "$1")"
  if [ -z "$v" ]; then
    v="$(awk '$1 == "go" { print $2; exit }' "$1")"
    [ -n "$v" ] || die "$1 has no go line"
    [[ "$v" == *.*.* ]] || v="$v.0"
    v="go$v"
  fi
  printf '%s' "$v"
}

for f in ${gomods[@]+"${gomods[@]}"}; do
  out="$OUT/govulncheck-$(printf '%s' "$f" | tr / _).json"
  toolchain="$(module_go "$f")"
  # A module's own packages, and the tools its go.mod pins (`tool` directives), which
  # it builds and runs too; a tools module may hold no package of its own.
  patterns=(./...)
  ! awk '$1 == "tool" { found = 1 } END { exit !found }' "$f" || patterns+=(tool)
  # Unbounded, govulncheck can outgrow a GitHub runner's memory on a large
  # module; the limit makes Go collect garbage sooner instead.
  (cd "$(dirname "$f")" && GOTOOLCHAIN="$toolchain" GOMEMLIMIT=4GiB govulncheck -format json "${patterns[@]}") >"$out" ||
    die "govulncheck failed in the module of $f"
  report_args+=(--govulncheck "$f" "$out")
done

exec "$HERE/dependency_scan_report.py" "${report_args[@]}" ${report_extra[@]+"${report_extra[@]}"}
