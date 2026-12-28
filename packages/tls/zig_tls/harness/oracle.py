#!/usr/bin/env python3
"""Runs the same calls on AWS-LC's libssl and on the Zig backend and compares
what a caller sees, then compares certificate verdicts with Go and OpenSSL.

usage: oracle.py <aws-lc zig-tls-peer> <zig zig-tls-peer> <oracle-corpus> <out dir>
                 [--openssl PATH] [--seed N] [--only TEXT] [--write]

oracle-corpus is built from oracle_corpus.go. Every difference has to be in
oracle.json under the exact name of its case, with the exact lines that differ
and a reason; one that is new, changed or gone fails the run. --write puts the
differences found into oracle.json, with "?" for reasons still to be written.
Two backends that agree can both have tested nothing, so oracle-manifest.json
names every case that has to run and how the ones with a purpose must end. It
is written by hand; a new case has to be added there too.
"""
import argparse
import collections
import concurrent.futures
import difflib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("reference")
parser.add_argument("zig")
parser.add_argument("corpus")
parser.add_argument("out")
parser.add_argument("--openssl", default="openssl")
parser.add_argument("--seed", type=int, default=1, help="0 picks one")
parser.add_argument("--only", default="", help="text in case names")
parser.add_argument("--write", action="store_true")
options = parser.parse_args()
options.seed = options.seed or random.randrange(1, 1 << 32)
out = os.path.abspath(options.out)
certificates = os.path.join(out, "certificates")
os.makedirs(certificates, exist_ok=True)
LIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "oracle.json")
MANIFEST = os.path.join(os.path.dirname(LIST), "oracle-manifest.json")
# Certificates that are refused before anybody judges them, and what shows it.
UNSENT = {"ed25519": "{} handshake -1 SSL NO_COMMON_SIGNATURE_ALGORITHMS", "usage-agreement": "cannot be used: KEY_USAGE_BIT_INCORRECT"}
problems = []


def verdict_in(case, seen):
    """None if the case ended without a verdict on the certificate."""
    _, role, _, name = case.split("/")
    judge = "client" if role == "server" else "server"
    if "accepted" in seen:
        return "accepted" if f"{judge} handshake 1" in seen else None
    refusals = {f"{judge} handshake -1 SSL {reason}" for reason in ("CERTIFICATE_VERIFY_FAILED", "KEY_USAGE_BIT_INCORRECT")}
    refusals.add(UNSENT.get(name, "").format(role))
    return "refused" if refusals.intersection(seen) else None


def spelled(patterns):
    """Every name that the patterns of the manifest stand for."""
    names = []
    for pattern in patterns:
        found = re.search(r"\{([^{}]*)\}", pattern)
        if not found:
            names.append(pattern)
            continue
        numbers = re.fullmatch(r"(\d+)-(\d+)", found[1])
        choices = range(int(numbers[1]), int(numbers[2]) + 1) if numbers else found[1].split(",")
        names += spelled(f"{pattern[:found.start()]}{choice}{pattern[found.end():]}" for choice in choices)
    return names


def kind_of(line):
    """What a line tells, without the answer: the last one of a kind counts."""
    return re.match(r"(?:client|server) (?:handshake |peer=)|secrets \w+|\w+", line)[0]


def check_manifest(name, cases, manifest):
    """The cases have to be there, get as far as they claim, and end as they
    should, on each backend for itself."""
    due = {case for case in spelled(manifest["cases"]) if options.only in case}
    due |= {case for case in chains() if options.only in case}
    for what, some in ("did not run", due - cases.keys()), ("are not in the manifest", cases.keys() - due):
        if some:
            problems.append(f"{name}: {len(some)} cases {what}: {sorted(some)[:4]}")
    for group in manifest["ends"]:
        for case in spelled(group["cases"]):
            if case not in due:
                if options.only in case:
                    problems.append(f"the manifest has an end for {case}, but not the case")
                continue
            last = {kind_of(line): line for line in cases.get(case, ()) if re.match(r"\w", line)}
            for line in group["lines"]:
                seen = last.get(kind_of(line), "nothing")
                if not seen.startswith(line):
                    problems.append(f"{name}: {case} has to end with {line!r}, not {seen!r}")
    obtains, rekeys = tuple(spelled(manifest["obtains"])), tuple(spelled(manifest["rekeys"]))
    for case, seen in cases.items():
        if case.startswith(obtains) and "nothing to resume" in seen:
            first = seen[:seen.index("nothing to resume")]
            if "client handshake 1" in first and "server handshake 1" in first:
                problems.append(f"{name}: {case} got no session from a good connection")
        if case.startswith(rekeys):
            updates = [line for line in seen if re.match(r"\d+ (peer )?rekeys? ", line)]
            failed = [line for line in updates if not re.search(r" -> 1( pending=|$)", line)]
            if failed or (not updates and "/fixed/" in case):
                problems.append(f"{name}: {case} did not update its keys: {failed[:1]}")
    for prefix in rekeys:
        some = [seen for case, seen in cases.items() if case.startswith(prefix)]
        if some and not any("rekey" in line for seen in some for line in seen):
            problems.append(f"{name}: no case of {prefix} updated any keys")


def corpus():
    with open(os.path.join(certificates, "corpus.tsv")) as f:
        return [line.rstrip("\n").split("\t") for line in f]


def chains():
    return {f"x509/{role}/{version}/{row[0]}" for role in ("server", "client") for version in ("tls12", "tls13") for row in corpus()}


def trace(name, peer):
    path = os.path.join(out, name + ".trace")
    with open(path, "wb") as f:
        code = subprocess.run([peer, "oracle", certificates, str(options.seed), options.only], stdout=f, timeout=600).returncode
    with open(path, encoding="utf-8", errors="backslashreplace") as f:
        lines = f.read().splitlines()
    cases, current = {}, None
    for line in lines:
        if line.startswith("case "):
            if line[5:] in cases:
                problems.append(f"{name}: two cases named {line[5:]}")
            current = cases[line[5:]] = []
        elif line.startswith("  "):
            current.append(line[2:])
    if code != 0 or not lines or lines[-1] != f"ran {len(cases)}":
        problems.append(f"{name}: ended early with {code}, after {list(cases)[-1:]}")
    for case, seen in cases.items():
        if not seen:
            problems.append(f"{name}: {case} shows nothing")
        if any("WRONG BYTE" in line for line in seen):
            problems.append(f"{name}: {case} delivers wrong bytes")
        if {"client handshake 1", "server handshake 1"} <= set(seen) and any(line.startswith("secrets ") and "false" in line for line in seen):
            problems.append(f"{name}: {case} gives the two sides different secrets")
        if case.startswith("x509/") and not verdict_in(case, seen):
            problems.append(f"{name}: {case} has no verdict: {seen}")
    return cases


def difference(ours, theirs):
    lines = []
    for kind, a, b, c, d in difflib.SequenceMatcher(None, ours, theirs, autojunk=False).get_opcodes():
        if kind != "equal":
            lines += ["-" + line for line in ours[a:b]] + ["+" + line for line in theirs[c:d]]
    return lines


def tls13(name):
    """The case of the backends that a verdict of Go or OpenSSL is compared with."""
    _, role, case = name.split("/")
    return f"x509/{role}/tls13/{case}"


def go_verdicts():
    text = subprocess.run([options.corpus, "verify", certificates], check=True, capture_output=True, text=True).stdout
    return {f"x509/{name}": verdict for name, verdict, _ in (line.split("\t") for line in text.splitlines())}


def openssl_verdicts():
    def judge(job):
        role, name, host, chain, _, roots = job
        command = [options.openssl, "verify", "-purpose", "ssl" + role, "-CAfile", roots, "-untrusted", chain]
        if role == "server":
            address = host.strip("[]")
            command += ["-verify_ip" if ":" in host or address.replace(".", "").isdigit() else "-verify_hostname", address]
        done = subprocess.run(command + [chain], cwd=certificates, capture_output=True, text=True, errors="replace")
        verdict = "accepted" if done.returncode == 0 else "refused"
        # Other failures are not a verdict: a crash, a wrong option, a file that cannot be read.
        if done.returncode and not (done.returncode == 2 and "verification failed" in done.stderr):
            verdict = None
            problems.append(f"openssl: no verdict on {role}/{name}: exit {done.returncode}: {done.stderr.strip()[-300:]}")
        return f"x509/{role}/{name}", verdict

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        return dict(pool.map(judge, [(role, *row) for role in ("server", "client") for row in corpus()]))


subprocess.run([options.corpus, "make", certificates], check=True)
print(f"seed {options.seed}", flush=True)
with concurrent.futures.ThreadPoolExecutor(2) as pool:
    reference, zig = pool.map(trace, ("aws-lc", "zig"), (options.reference, options.zig))
if list(reference) != list(zig):
    problems.append("the backends ran different cases")
count = collections.Counter(name.split("/")[0] for name in reference)
if not reference:
    problems.append(f"no case has {options.only!r} in its name")
with open(MANIFEST, encoding="utf-8") as f:
    manifest = json.load(f)
for name, cases in ("aws-lc", reference), ("zig", zig):
    check_manifest(name, cases, manifest)

found = {"zig": {name: difference(reference[name], zig[name]) for name in reference if name in zig and reference[name] != zig[name]}}
for judge, verdicts in (("go", go_verdicts()), ("openssl", openssl_verdicts())):
    found[judge] = {}
    compared = 0
    for name, verdict in verdicts.items():
        # TLS 1.2 is more lenient about key usage than any verifier.
        seen = reference.get(tls13(name))
        if seen is None:
            continue
        compared += 1
        ours = verdict_in(tls13(name), seen)
        if ours and verdict and ours != verdict:
            found[judge][name] = ["-" + ours, "+" + verdict]
    if compared != sum(name.startswith("x509/") and "/tls13/" in name for name in reference):
        problems.append(f"{judge} judged {compared} chains")

incomplete = bool(problems)

with open(LIST, encoding="utf-8") as f:
    listed = json.load(f)
known = {judge: {} for judge in found}
for judge, groups in listed.items():
    for group in groups:
        for name in group["cases"]:
            if name in known[judge]:
                problems.append(f"{judge}: {name} is listed twice")
            known[judge][name] = (group["difference"], group["reason"])

for judge, differences in found.items():
    for name, lines in differences.items():
        if name not in known[judge]:
            problems.append(f"{judge}: {name} differs:\n    " + "\n    ".join(lines[:40]))
        elif known[judge][name][0] != lines:
            problems.append(f"{judge}: {name} differs in another way than listed:\n    " + "\n    ".join(lines[:40]))
        elif known[judge][name][1] in ("", "?"):
            problems.append(f"{judge}: {name} is listed without a reason")
    for name in known[judge]:
        if name not in differences and options.only in (name if judge == "zig" else tls13(name)):
            problems.append(f"{judge}: {name} is listed but does not differ")

if options.write:
    if options.only:
        sys.exit("--write needs all cases")
    if incomplete:
        sys.exit("\n".join(["FAILED " + problem for problem in problems] + ["nothing written, because the run is not complete"]))
    for judge, differences in found.items():
        groups = {}
        for name, lines in differences.items():
            old = known[judge].get(name)
            reason = old[1] if old and old[0] == lines else "?"
            groups.setdefault((reason, tuple(lines)), []).append(name)
        listed[judge] = [{"reason": reason, "difference": lines, "cases": names} for (reason, lines), names in groups.items()]
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=os.path.dirname(LIST), delete=False) as f:
        json.dump(listed, f, indent=2)
        f.write("\n")
    shutil.copymode(LIST, f.name)
    os.replace(f.name, LIST)

for problem in problems:
    print("FAILED", problem)
print(", ".join(f"{count[suite]} {suite}" for suite in count) + " cases; "
      + ", ".join(f"{len(differences)} known differences from {judge}" if judge != "zig" else f"{len(differences)} between the backends" for judge, differences in found.items())
      + f"; {len(problems)} problems")
sys.exit(bool(problems))
