#!/usr/bin/env python3
"""Compares the result of every test with the one a committed list expects.

usage: baseline.py bogo <json-output of the runner> <its exit status> <its log> <list> [--only GLOB;GLOB] [--update]
       baseline.py anvil <results dir of TLS-Anvil> <its exit status> <list> [--update]

bogo.sh and anvil.sh call this. Any difference makes the exit status 1: a test
that is new, that is gone, that fails, and also one that passes or is skipped
when the list says otherwise. --only limits a run and the comparison to the
tests with matching names. --update writes the results to the list instead.
It also changes what the lists that include this one expect, so their modes
have to run again: all others after bogo-zig.txt.

A list has one line for each test, sorted by name: the result, the name, for a
failed test also how it failed, and after "  # " the reason. A failure without
a reason is an error, so --update leaves a "?" to replace. "include FILE" at
the top starts with the lines of another list; the rest of the file then holds
only what differs, with ABSENT for a test that does not exist here.

A test with a race can have less in its line: "FAIL" alone allows any way to
fail, "FAIL|PARTIAL" and "PASS|DISABLED" either result. These need a reason
too, and no line can allow a failure together with anything better.
"""
import argparse
import collections
import fnmatch
import glob
import json
import os
import re
import sys
import tempfile

# Results that need no explanation.
QUIET = ("PASS", "CONCEPTUAL", "SKIP", "DISABLED", "ABSENT")


class Broken(Exception):
    """The run or the list cannot be trusted at all."""


def included(path, line):
    """The list that a line of the list at `path` includes, or None."""
    words = line.split()
    if len(words) != 2 or words[0] != "include":
        return None
    return os.path.realpath(os.path.join(os.path.dirname(path), words[1]))


def load(path):
    """Returns the comment and include lines, the included entries and all
    entries; an entry is a result and its reason."""
    head, base, entries = [], {}, {}
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        raise Broken(f"there is no list {path}")
    seen = set()
    for line in lines:
        if not line or line.startswith("#"):
            head.append(line)
            continue
        if other := included(path, line):
            if seen:
                raise Broken(f"{path}: include comes first")
            head.append(line)
            base = load(other)[2]
            entries = dict(base)
            continue
        entry, _, reason = line.partition("  # ")
        result, _, name = entry.partition(" ")
        # How it failed belongs to the result.
        name, _, how = name.partition(" ")
        if how:
            result += " " + how
        choices = result.split()[0].split("|")
        if not name or not all(map(str.isupper, choices)) or len({choice in QUIET for choice in choices}) > 1:
            raise Broken(f"{path}: cannot read {line!r}")
        if name in seen:
            raise Broken(f"{path}: {name} is there twice")
        seen.add(name)
        entries[name] = (result, reason)
    return head, base, {name: entry for name, entry in entries.items() if entry[0] != "ABSENT"}


def replace(path, text):
    """Whatever stops this, or another update at the same time, leaves a whole
    file: the old one or a new one."""
    path = os.path.realpath(path)
    if os.path.exists(path):
        mode = os.stat(path).st_mode & 0o777
    else:
        mask = os.umask(0)
        os.umask(mask)
        mode = 0o666 & ~mask
    handle, new = tempfile.mkstemp(prefix=os.path.basename(path) + ".", dir=os.path.dirname(path))
    try:
        with open(handle, "w", newline="\n") as f:
            f.write(text)
        os.chmod(new, mode)
        os.replace(new, path)
    except BaseException:
        os.unlink(new)
        raise


def save(path, actual, selected):
    """Writes the results of the selected tests; everything else stays."""
    head, base, old = load(path) if os.path.exists(path) else ([], {}, {})
    new = {name: entry for name, entry in old.items() if not selected(name)}
    for name, result in actual.items():
        known, reason = old.get(name, (None, ""))
        if known and matches(known, result):
            result = known
        new[name] = (result, reason if known == result else "" if result in QUIET else "?")
    changed = {name: entry for name, entry in new.items() if base.get(name) != entry}
    changed.update({name: ("ABSENT", "") for name in base if name not in new})
    lines = list(head)
    for name, (result, reason) in sorted(changed.items()):
        result, _, how = result.partition(" ")
        lines.append(f"{result} {name}{how and ' ' + how}" + (f"  # {reason}" if reason else ""))
    replace(path, "".join(line + "\n" for line in lines))


def including(path):
    """The names of the lists that include this one, also through another."""
    found = []
    for other in sorted(glob.glob(os.path.join(glob.escape(os.path.dirname(path)), "*.txt"))):
        with open(other) as f:
            if os.path.realpath(path) in [included(other, line) for line in f.read().splitlines()]:
                found += [os.path.basename(other)] + including(other)
    return sorted(set(found))


def matches(expected, result):
    """Whether a result is the listed one, or one of the listed ones."""
    return expected == result or (result is not None and " " not in expected and result.split()[0] in expected.split("|"))


def compare(expected, actual):
    """Returns a line for each difference between two maps from names to
    results."""
    differences = []
    for name in sorted(expected.keys() | actual.keys()):
        old, new = expected.get(name), actual.get(name)
        if old is not None and matches(old, new):
            continue
        kind = "MISSING" if new is None else "NEW" if old is None else "FIXED" if new == "PASS" else "CHANGED"
        differences.append(f"{kind} {name}: expected {old or 'no such test'}, got {new or 'no result'}")
    return differences


def judge(path, actual, selected=lambda name: True, update=False):
    """Prints the outcome and returns whether the run is as expected."""
    print(f"{len(actual)} tests: " + ", ".join(f"{n} {r}" for r, n in sorted(collections.Counter(r.split()[0] for r in actual.values()).items())))
    if "PASS" not in actual.values():
        raise Broken("no test passed")
    if update:
        save(path, actual, selected)
        print("wrote " + path)
        if others := including(path):
            print("run these again, which include it: " + ", ".join(others))
    entries = {name: entry for name, entry in load(path)[2].items() if selected(name)}
    good = True
    for name, (result, reason) in sorted(entries.items()):
        if result in QUIET:
            continue
        if reason in ("", "?"):
            good = False
            print(f"NO REASON in {os.path.basename(path)} for {result} {name}")
        elif matches(result, actual.get(name)):
            print(f"known {actual[name]}: {name} ({reason})")
    differences = compare({name: entry[0] for name, entry in entries.items()}, actual)
    print("\n".join(differences + [f"{len(differences)} differences from {os.path.basename(path)}"]))
    return good and not differences


def read_json(path, status):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError) as error:
        raise Broken(f"no usable results after exit status {status}: {error}")


def reasons(wanted, part):
    """The reason that the runner looked for, and all that the shim printed
    instead: the difference that this entry excuses, and no other."""
    if wanted is None:
        return ""
    printed = re.findall(r"^\d+:error:[0-9a-f]+:[^:\n]*:[^:\n]*:([^:\n]+):", part, re.M)
    return f" (wanted {wanted.strip(':') or 'none'}, got {'/'.join(printed) or 'none'})"


def bogo_results(path, status, log):
    report = read_json(path, status)
    if report.get("interrupted", True):
        raise Broken("the runner was interrupted")
    with open(log, errors="replace") as f:
        text = f.read()
    actual = {name: test["actual"] for name, test in report["tests"].items()}
    if unknown := set(actual.values()) - {"PASS", "FAIL", "SKIP"}:
        raise Broken(f"unknown results {unknown}")
    # It exits with 1 for failed tests, but also when it breaks down.
    failed = [name for name, result in actual.items() if result == "FAIL"]
    if status != int(bool(failed)):
        raise Broken(f"the runner ended with status {status}, which its results do not explain")
    # The runner repeats a test whose shim hung or was killed, and reports
    # only the second attempt.
    if retried := re.findall(r"Retrying (\S+ \(.*?\))$", text, re.M):
        raise Broken("the first attempt was lost: " + ", ".join(retried))
    # A known failure must not turn into another one, such as a success where
    # a refusal is due. Each test has its own part of the log.
    parts = re.split(r"^FAILED \((\S+)\)\n", text, flags=re.M)
    how = dict(zip(parts[1::2], parts[2::2]))
    pattern = r"(.*?)(?: \(wanted '(.*?)' / '.*?'\))?: local error '(.*?)', child error '(.*?)', stdout:\n"
    for name in failed:
        found = re.match(pattern, how.get(name, ""), re.S)
        if not found:
            raise Broken(f"the log does not tell how {name} failed")
        kind, wanted, local, child = found.groups()
        # The shim's word for a crash or a broken check, or what ended it.
        if child not in ("none", "exit status 1"):
            raise Broken(f"the shim of {name} broke down: {child}")
        # Bytes and ports change from run to run.
        text = re.sub(r"\d+\.\d+\.\d+\.\d+:\d+|\b[0-9a-f]{12,}\b", "...", f"{kind}{reasons(wanted, how[name])}, {local}")
        actual[name] = f"FAIL [{' '.join(text.split())[:200]}, {child}]"
    return actual


# CONCEPTUAL is TLS-Anvil's word for a pass with, for example, another alert
# than it would like. PARTIAL failed for some parameters only.
ANVIL = {"STRICTLY_SUCCEEDED": "PASS", "CONCEPTUALLY_SUCCEEDED": "CONCEPTUAL", "PARTIALLY_FAILED": "PARTIAL", "FULLY_FAILED": "FAIL", "DISABLED": "DISABLED"}


def anvil_results(directory, status):
    report = read_json(os.path.join(directory, "report.json"), status)
    if status != 0:
        raise Broken(f"TLS-Anvil ended with status {status}")
    actual = {}
    for path in glob.glob(os.path.join(directory, "results", "*", "_testRun.json")):
        test = read_json(path, status)
        name = test["TestClass"].removeprefix("de.rub.nds.tlstest.suite.tests.") + "." + test["TestMethod"]
        if name in actual or test["Result"] not in ANVIL:
            raise Broken(f"{name} is there twice or has the result {test['Result']}")
        actual[name] = ANVIL[test["Result"]]
        if "FAILED" in test["Result"]:
            how = {str(test["FailedReason"]).removeprefix("org.opentest4j.AssertionFailedError: ").split(" ==> ")[0]}
            how |= {info for case in test["TestCases"] for info in case.get("AdditionalResultInformation") or ()}
            actual[name] += " [" + " ".join("; ".join(sorted(how)).split())[:300] + "]"
    # The report counts the tests on its own.
    if not report["TotalTests"] == report["FinishedTests"] == len(actual) or report["TestSuiteErrorTests"]:
        raise Broken(f"{len(actual)} results, but {report['FinishedTests']} of {report['TotalTests']} tests finished, {report['TestSuiteErrorTests']} with errors")
    return actual


def matcher(only):
    """The runner's own idea of a match, which has no other wildcards here."""
    if not only:
        return lambda name: True
    if set(only) & set("[]\\{}"):
        raise Broken("--only takes no wildcards but * and ?")
    return lambda name: any(fnmatch.fnmatchcase(name, pattern) for pattern in only.split(";"))


def main():
    parser = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1])
    parser.add_argument("suite", choices=("bogo", "anvil"))
    parser.add_argument("results")
    parser.add_argument("status", type=int)
    parser.add_argument("rest", nargs="+")
    parser.add_argument("--only", default="")
    parser.add_argument("--update", action="store_true")
    options = parser.parse_args()
    try:
        if options.suite == "bogo":
            log, path = options.rest
            actual, selected = bogo_results(options.results, options.status, log), matcher(options.only)
        else:
            path, = options.rest
            actual, selected = anvil_results(options.results, options.status), matcher("")
        good = judge(path, actual, selected, options.update)
    except Broken as error:
        print(f"BROKEN: {error}")
        good = False
    print("as expected" if good else "FAILED")
    sys.exit(not good)


if __name__ == "__main__":
    main()
