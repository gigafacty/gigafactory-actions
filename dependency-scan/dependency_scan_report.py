#!/usr/bin/env python3
"""Turn OSV-Scanner's and govulncheck's output into the dependency scan's result.

Every finding fails the scan. OSV-Scanner applies osv-scanner.toml itself;
govulncheck cannot read it, so this applies the same entries to govulncheck's
findings, and refuses an entry without an ignoreUntil date and a reason.

Prints the findings and the packages the scan could not check, and with
--gchat writes a Google Chat webhook message when there are findings.

Exit status: 0 no findings, 1 findings, 2 a bad config or input.

Usage: dependency_scan_report.py --config osv-scanner.toml --osv osv.json
         [--govulncheck <go.mod> <output.json>]... [--lockfile <path>]...
         [--private-go-prefix <module path prefix>]...
         [--gchat <message.json> --name <repo> --run-url <url> --trigger <text>]
"""

import argparse
import datetime
import json
import os
import re
import sys
import tomllib
from dataclasses import dataclass

# OSV-Scanner skips an npm package that does not resolve from the public
# registry, such as gigafactory's private ones, without saying so.
PUBLIC_NPM_REGISTRY = "https://registry.npmjs.org/"
ADVISORY_URL = "https://osv.dev/vulnerability/{}"

# Far below the 32,000 bytes Google Chat takes in one message: a space reads
# the worst findings, and the run lists the rest.
TEXT_LIMIT = 3900
NOT_SCANNED_LIMIT = 1000
# A package with dozens of advisories would crowd out the others.
IDS_PER_LINE = 3

GO_REQUIRE_RE = re.compile(r"^\s*(?:require\s+)?(\S+)\s+(v\S+)")
GO_LOCAL_REPLACE_RE = re.compile(r"^\s*(?:replace\s+)?(\S+)(?:\s+v\S+)?\s+=>\s+\.\.?/")


class ScanError(Exception):
    pass


@dataclass
class Finding:
    package: str
    version: str
    lockfile: str
    ids: list
    severity: float | None = None
    # Go only: whether the code calls the affected function, None when govulncheck did not say.
    called: bool | None = None

    def detail(self):
        parts = []
        if self.severity is not None:
            parts.append(f"severity {self.severity:g}")
        if self.called is not None:
            parts.append("called" if self.called else "not called")
        return ", ".join(parts)


@dataclass
class GoVuln:
    id: str
    names: set
    module: str = ""
    version: str = ""
    called: bool = False


def utc_until(value, entry):
    if isinstance(value, datetime.datetime):
        return value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)
    if isinstance(value, datetime.date):
        return datetime.datetime(value.year, value.month, value.day, tzinfo=datetime.timezone.utc)
    raise ScanError(f"osv-scanner.toml: {entry}: ignoreUntil is not a date")


def active_ignores(path):
    """The ids osv-scanner.toml ignores today; every entry needs ignoreUntil and a reason."""
    try:
        with open(path, "rb") as f:
            config = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ScanError(f"{path}: {e}") from e
    now = datetime.datetime.now(datetime.timezone.utc)
    errors, active = [], set()
    for n, entry in enumerate(config.get("IgnoredVulns", []), 1):
        name = f"entry {n} ({entry.get('id', 'no id')})"
        if not entry.get("id"):
            errors.append(f"{path}: {name} has no id")
        if "ignoreUntil" not in entry:
            errors.append(f"{path}: {name} has no ignoreUntil date")
        if not str(entry.get("reason", "")).strip():
            errors.append(f"{path}: {name} has no reason")
        if errors:
            continue
        if now < utc_until(entry["ignoreUntil"], name):
            active.add(entry["id"])
    if errors:
        raise ScanError("\n".join(errors))
    return active


def read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise ScanError(f"{path}: {e}") from e


def osv_findings(path):
    findings = []
    for result in read_json(path).get("results", []):
        lockfile = os.path.relpath(result["source"]["path"])
        for pkg in result.get("packages", []):
            p = pkg["package"]
            for group in pkg.get("groups", []):
                sev = group.get("max_severity")
                findings.append(Finding(
                    p["name"], p["version"], lockfile, list(group["ids"]), float(sev) if sev else None,
                ))
    return findings


def govulncheck_vulns(path):
    """govulncheck's findings by advisory id; its JSON output is a stream of objects."""
    try:
        with open(path) as f:
            text = f.read()
    except OSError as e:
        raise ScanError(f"{path}: {e}") from e
    decoder, pos, vulns = json.JSONDecoder(), 0, {}
    try:
        while True:
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos == len(text):
                break
            msg, pos = decoder.raw_decode(text, pos)
            if "osv" in msg:
                entry = msg["osv"]
                vulns.setdefault(entry["id"], GoVuln(entry["id"], set())).names.update(
                    [entry["id"], *entry.get("aliases", [])])
            elif "finding" in msg:
                finding = msg["finding"]
                vuln = vulns.setdefault(finding["osv"], GoVuln(finding["osv"], {finding["osv"]}))
                top = finding["trace"][0]
                vuln.module, vuln.version = top["module"], top.get("version", "").removeprefix("v")
                vuln.called = vuln.called or bool(top.get("function"))
    except (ValueError, KeyError, IndexError) as e:
        raise ScanError(f"{path}: not govulncheck output: {e}") from e
    # An OSV entry with no finding is only the database's description of it.
    return {k: v for k, v in vulns.items() if v.module}


def merge_go(findings, gomod, vulns, ignored):
    """Labels OSV-Scanner's findings in this go.mod and adds govulncheck's others."""
    matched = set()
    for f in findings:
        if f.lockfile != gomod:
            continue
        same = [v for v in vulns.values() if v.names & set(f.ids)]
        if same:
            f.called = any(v.called for v in same)
            matched.update(v.id for v in same)
    for v in vulns.values():
        if v.id in matched or v.names & ignored:
            continue
        others = sorted(v.names - {v.id})
        findings.append(Finding(v.module, v.version, gomod, [v.id, *others], called=v.called))


def private_packages(lockfiles, go_prefixes):
    """name version -> the lockfiles that pin it, for every package no public database covers.

    Go has no resolved URL: a module under one of go_prefixes is checked, but no
    public database has it. One replaced by a folder in the repo is scanned as
    its own module.
    """
    found = {}
    for path in lockfiles:
        name = os.path.basename(path)
        if name == "package-lock.json":
            for key, entry in read_json(path).get("packages", {}).items():
                # A key outside node_modules is the project or a workspace, and
                # a link or file: package is a folder in the repo: their
                # dependencies are entries of their own.
                if "node_modules/" not in key or entry.get("link"):
                    continue
                resolved = entry.get("resolved", "")
                if resolved.startswith(PUBLIC_NPM_REGISTRY) or resolved.startswith("file:"):
                    continue
                pkg = key.rsplit("node_modules/", 1)[-1]
                found.setdefault(f"{pkg} {entry.get('version', '?')}", []).append(path)
        elif name == "go.mod":
            with open(path) as f:
                lines = f.readlines()
            local = {m.group(1) for m in map(GO_LOCAL_REPLACE_RE.match, lines) if m}
            for line in lines:
                m = GO_REQUIRE_RE.match(line)
                if m and m.group(1).startswith(tuple(go_prefixes)) and m.group(1) not in local:
                    found.setdefault(f"{m.group(1)} {m.group(2).removeprefix('v')}", []).append(path)
    return {k: sorted(set(v)) for k, v in sorted(found.items())}


def ordered(findings):
    return sorted(findings, key=lambda f: (-(f.severity or 0), f.package, f.version, f.lockfile))


def report_lines(findings, private):
    lines = [f"{len(findings)} findings:" if findings else "No findings."]
    for f in findings:
        detail = f.detail()
        lines.append(f"  {f.package} {f.version}  {f.lockfile}  {', '.join(f.ids)}" + (f"  ({detail})" if detail else ""))
    if private:
        lines.append("Not scanned, since no public advisory database covers them:")
        lines += [f"  {pkg}  {', '.join(paths)}" for pkg, paths in private.items()]
    if findings:
        lines.append(
            "Upgrade each package, or add an entry with ignoreUntil and reason to osv-scanner.toml."
        )
    return lines


def chat_text(text):
    """Text from a lockfile, safe in a Chat message: <...> is a link or a mention there."""
    return text.replace("<", "\u2039").replace(">", "\u203a")


def gchat_message(findings, private, name, run_url, trigger):
    count = len(findings)
    head = [
        f"*{name}: Vulnerability and malware check: {count} finding{'s' if count != 1 else ''}*",
        f"Found in {chat_text(trigger)} · <{run_url}|See the run>",
    ]
    tail = []
    if private:
        tail.append(chat_text(f"Not scanned: {', '.join(private)}")[:NOT_SCANNED_LIMIT])
    lines = []
    for f in findings:
        ids = [f"<{ADVISORY_URL.format(i)}|{chat_text(i)}>" for i in f.ids[:IDS_PER_LINE]]
        if len(f.ids) > IDS_PER_LINE:
            ids.append(f"+{len(f.ids) - IDS_PER_LINE} more")
        detail = f.detail()
        lines.append(chat_text(f"*{f.package}* {f.version} in `{f.lockfile}`: ") + ", ".join(ids)
                     + (f" ({detail})" if detail else ""))
    room = TEXT_LIMIT - sum(len(line) + 1 for line in head + tail)
    shown = []
    for line in lines:
        if len(line) + 1 > room:
            break
        shown.append(line)
        room -= len(line) + 1
    if len(shown) < len(lines):
        shown.append(f"<{run_url}|and {len(lines) - len(shown)} more in the run>")
    return {"text": "\n".join(head + shown + tail)}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", required=True)
    parser.add_argument("--osv", required=True)
    parser.add_argument("--govulncheck", action="append", default=[], nargs=2, metavar=("GO_MOD", "OUTPUT"))
    parser.add_argument("--lockfile", action="append", default=[])
    parser.add_argument("--private-go-prefix", action="append", default=[])
    parser.add_argument("--gchat")
    parser.add_argument("--name")
    parser.add_argument("--run-url")
    parser.add_argument("--trigger")
    args = parser.parse_args()
    if args.gchat and not (args.name and args.run_url and args.trigger):
        parser.error("--gchat needs --name, --run-url and --trigger")

    try:
        ignored = active_ignores(args.config)
        findings = osv_findings(args.osv)
        for gomod, output in args.govulncheck:
            merge_go(findings, gomod, govulncheck_vulns(output), ignored)
        private = private_packages(args.lockfile, args.private_go_prefix)
    except ScanError as e:
        print(f"dependency-scan: {e}", file=sys.stderr)
        return 2

    findings = ordered(findings)
    print("\n".join(report_lines(findings, private)))
    if findings and args.gchat:
        with open(args.gchat, "w") as f:
            json.dump(gchat_message(findings, private, args.name, args.run_url, args.trigger), f)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
