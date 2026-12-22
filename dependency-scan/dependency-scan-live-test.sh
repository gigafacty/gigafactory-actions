#!/usr/bin/env bash
# Runs dependency-scan.sh with the real osv-scanner and govulncheck against
# known-bad versions in throwaway repos, so a scanner that stops finding things
# fails the job before its silence passes as a clean scan. Needs both tools on
# PATH, go, and the network. scripts/test_dependency_scan.py covers the rest with fake tools.
#
# Usage: dependency-scan-live-test.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PASSED=0
FAILED=0

for tool in osv-scanner govulncheck go jq; do
  command -v "$tool" >/dev/null || { echo "dependency-scan-live-test: $tool is not on PATH" >&2; exit 2; }
done

# lockfile <package> <version>: an npm lockfile that pins one package from the
# public registry; osv-scanner skips a package with no public resolved URL.
lockfile() {
  jq -n --arg n "$1" --arg v "$2" '{name: "t", lockfileVersion: 3, packages: {"": {name: "t"},
    ("node_modules/" + $n): {version: $v, resolved: "https://registry.npmjs.org/\($n)/-/\($n)-\($v).tgz"}}}' >package-lock.json
}

# live_case <want-rc> <setup-fn> <check-fn>: one scan case, on the real tools.
live_case() {
  local want="$1" setup="$2" check="$3" dir rc=0
  dir="$(cd "$(mktemp -d)" && pwd -P)"
  (
    cd "$dir"
    git init -q .
    printf '# Exceptions to the dependency scan.\n' >osv-scanner.toml
    "$setup"
    # A throwaway repo: everything in it is the fixture.
    git add -A
    local got=0
    "$HERE/dependency-scan.sh" "$dir/results" >out 2>&1 || got=$?
    [ "$got" -eq "$want" ] || { echo "exit $got, want $want"; cat out; exit 1; }
    "$check" || { cat out; exit 1; }
  ) || rc=1
  rm -rf "$dir"
  if [ "$rc" -eq 0 ]; then
    PASSED=$((PASSED + 1))
  else
    FAILED=$((FAILED + 1))
    echo "FAIL: $setup"
  fi
}

# A name no registry has, so no advisory can ever match it.
clean()        { lockfile gigafactory-dependency-scan-fixture 1.0.0; }
vulnerable()   { lockfile lodash 4.17.15; }
malicious()    { lockfile flatmap-stream 0.1.1; }
# ignored_until <date>: lodash with every advisory osv.dev has for it today ignored until then.
ignored_until() {
  vulnerable
  osv-scanner scan --format json -L package-lock.json 2>/dev/null |
    jq -r '.results[].packages[].vulnerabilities[].id' |
    while read -r id; do
      printf '\n[[IgnoredVulns]]\nid = "%s"\nignoreUntil = %s\nreason = "test"\n' "$id" "$1" >>osv-scanner.toml
    done
}
ignored()      { ignored_until 2999-01-01; }
expired()      { ignored_until 2000-01-01; }
# golang.org/x/text before 0.3.7 has GO-2021-0113 in language.Parse, which main calls.
go_called() {
  printf 'module example.com/t\n\ngo 1.25.0\n\nrequire golang.org/x/text v0.3.6\n' >go.mod
  printf 'package main\n\nimport "golang.org/x/text/language"\n\nfunc main() { _, _ = language.Parse("en") }\n' >main.go
  go mod tidy
}

says_clean()      { grep -q 'No findings' out; }
names_lodash()    { grep 'lodash 4.17.15' out | grep -q 'GHSA-p6mc-m468-83gw'; }
names_malware()   { grep 'flatmap-stream 0.1.1' out | grep -q 'MAL-'; }
names_go_called() { grep 'golang.org/x/text 0.3.6' out | grep 'GO-2021-0113' | grep 'called' | grep -qv 'not called'; }

live_case 0 clean says_clean
live_case 1 vulnerable names_lodash
live_case 1 malicious names_malware
live_case 0 ignored says_clean
live_case 1 expired names_lodash
live_case 1 go_called names_go_called

echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
