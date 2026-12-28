#!/usr/bin/env python3
"""Runs the scripts of tlsfuzzer.json against zig-tls-peer.

usage: tlsfuzzer.py <tlsfuzzer checkout> <python with tlslite-ng> <zig-tls-peer> <out dir>
                    [--shard I/N] [--jobs J] [--only TEXT] [--update]

The checkout has to be commit 51aad6e9ae42f5b045fa9b76129fe0746631784d without
changes, and the python has tlslite-ng 0.9.0b2, ecdsa 0.19.2 and kyber-py 1.2.0. Logs and results go
to the out dir. --only runs the scripts whose name contains TEXT. --shard and
--only are as strict as a full run about the scripts that they leave.

Most TLS 1.2 scripts name a CBC suite with DHE or RSA key transport while they
test something else. In groups marked "gcm" such names stand for ECDHE with
AES-128-GCM instead. Groups marked "hello" also get what that change needs:
the groups in a ClientHello that names none, and the ServerKeyExchange.

"scripts" in tlsfuzzer.json gives the reasons for whole scripts that are not
run. tlsfuzzer-expected.json has, for every run of a script, the number of
conversations that pass, a digest of their names and how often each passed, and
each one that fails with its exact outcome, which
is the error that the script reports. So another conversation cannot take the
place of one that is gone. The names that passed are in the results in the out
dir. What a script skips has to be just what the list tells it to leave out
with -e. A second run of a script with other
arguments has "#2" after its name. "outside" conversations need a feature that
the library leaves out on purpose, or are wrong themselves; "known" ones are
differences that stay. Every difference from that file makes the exit status
1: a new failure, another outcome, a listed failure that passes or is gone,
another number of passes. So does a script without any pass and one that lists
"sanity", its own control, unless it has a "whole" reason to be out of scope.
A script that repeats its conversations until chance has it right has a
"repeats" reason, and each of its conversations counts as one pass, there and
in the digest. Where a script picks its conversations by chance, "sample" has
the form of their names, "length: {}", and the highest number; the digest takes
any that are in range and passed once for one another.
"required" in tlsfuzzer.json has the refusals that must stay, in the same form
and by the same names: if one of these conversations passes or fails in another
way, a security check may be gone. They count like the "outside" ones, but
--update neither writes them nor saves anything for a script that breaks them.
--update writes what happened, with the reason "?" where it is up to you. A
script that broke down keeps its entry. Update from one run at a time.
It also removes the entries of scripts that are no longer in the list, and
prints them. With a --list of your own it needs an --expected of your own too.
"""
import argparse
import ast
import collections
import concurrent.futures
import hashlib
import json
import os
import re
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import time

if sys.argv[1:2] == ["--as-gcm"]:
    # This file's directory; its name would hide the package.
    sys.path.pop(0)
    from tlslite.constants import CipherSuite

    for name in list(vars(CipherSuite)):
        if re.fullmatch(r"TLS_(RSA|DHE_RSA|ECDHE_RSA)_WITH_AES_(128|256)_CBC_SHA(256|384)?", name):
            setattr(CipherSuite, name, CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
        if re.fullmatch(r"TLS_ECDHE_ECDSA_WITH_AES_(128|256)_CBC_SHA(256|384)?", name):
            setattr(CipherSuite, name, CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
    from tlslite.constants import ExtensionType, GroupName, SignatureScheme
    from tlslite.extensions import SignatureAlgorithmsExtension, SupportedGroupsExtension
    from tlsfuzzer import expect, messages, runner

    sha256 = SignatureAlgorithmsExtension().create(
        [SignatureScheme.rsa_pss_rsae_sha256, SignatureScheme.rsa_pkcs1_sha256])
    # These name groups but no signature schemes, which means SHA-1.
    no_signatures = ["scripts/test-ecdhe-%s.py" % name for name in (
        "rsa-key-exchange", "rsa-key-share-random", "padded-shared-secret")]
    plain_init = messages.ClientHelloGenerator.__init__

    def hello_init(self, ciphers=None, extensions=None, *rest, **named):
        if extensions is None or ExtensionType.supported_groups not in extensions:
            extensions = dict(extensions or {})
            extensions[ExtensionType.supported_groups] = SupportedGroupsExtension().create([GroupName.secp256r1])
            extensions.setdefault(ExtensionType.signature_algorithms, sha256)
        elif sys.argv[0] in no_signatures:
            extensions = dict(extensions)
            extensions.setdefault(ExtensionType.signature_algorithms, sha256)
        plain_init(self, ciphers, extensions, *rest, **named)

    plain_run = runner.Runner.run

    def run_conversation(self):
        pending, seen = [self.conversation], set()
        while pending:
            node = pending.pop()
            if node is None or id(node) in seen:
                continue
            seen.add(id(node))
            if type(node) is expect.ExpectCertificate and isinstance(
                    node.child, (expect.ExpectServerHelloDone, expect.ExpectCertificateRequest)):
                key_exchange = expect.ExpectServerKeyExchange()
                key_exchange.child = node.child
                node.child = key_exchange
            pending += [node.child, node.next_sibling]
        plain_run(self)

    # These two pass a description where the level belongs, which breaks even
    # their sanity checks.
    plain_alert = messages.AlertGenerator.__init__

    def alert_init(self, level=1, description=0):
        plain_alert(self, level or 1, description)

    if sys.argv[3].startswith("scripts/test-invalid-server-name-extension"):
        messages.AlertGenerator.__init__ = alert_init
    if sys.argv[2] == "hello":
        messages.ClientHelloGenerator.__init__ = hello_init
        runner.Runner.run = run_conversation
    sys.argv = sys.argv[3:]
    runpy.run_path(sys.argv[0], run_name="__main__")
    sys.exit(0)

PINNED = "51aad6e9ae42f5b045fa9b76129fe0746631784d"
COUNTS = ("SKIP", "PASS", "XFAIL", "FAIL", "XPASS")


def read_log(text):
    """Returns the counts at the end of a script's output and a list with the
    name and the outcome of each conversation that failed. "passed" has the
    name of each one that passed and how often it did."""
    counts = {}
    for name in COUNTS:
        found = re.findall(rf"^{name}: (\d+)", text, re.M)
        counts[name] = int(found[-1]) if found else 0
    failed, passed = [], collections.Counter()
    name, error, trace = None, None, False
    # The end counts as a last conversation.
    for line in text.splitlines() + ["end ..."]:
        if (start := re.fullmatch(r'"(.*)" repeat \d+(?:\.\.\.)?|(\S.*) \.\.\.', line)) or line == "Test end":
            if name is not None and error:
                failed.append([name, error])
            name, error, trace = start and (start[1] or start[2]), None, False
        elif line == "OK" and name is not None:
            passed[name] += 1
        elif line == "Traceback (most recent call last):":
            error, trace = None, True
        elif trace and line and not line.startswith(" "):
            # The first line of the message, without addresses. An exception
            # that came while handling another one has a traceback of its own
            # below, and the last one is what the script reports.
            error, trace = re.sub(r"0x[0-9a-f]{6,}", "0x?", line)[:300], False
    # The script's own list; what does not agree with it is not understood.
    listed = text.rsplit("FAILED:\n", 1)[1] if "FAILED:\n" in text else ""
    names = [ast.literal_eval(line.strip()) for line in listed.splitlines() if line.startswith("\t")]
    understood = (sorted(names) == sorted(n for n, _ in failed) and len(names) == counts["FAIL"]
                  and passed.total() == counts["PASS"])
    return {"counts": counts, "passed": dict(sorted(passed.items())), "failed": sorted(failed), "understood": understood}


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


def broke_down(result):
    """Whether the results of a script cannot be used, not even as failures."""
    counts = result["counts"]
    return (result["code"] != int(bool(counts["FAIL"])) or not result["understood"] or counts["XFAIL"] or counts["XPASS"]
            or not counts["PASS"] + counts["FAIL"])


def passes(result, entry):
    return len(result["passed"]) if "repeats" in entry else result["counts"]["PASS"]


def digest(result, entry):
    """Stands for the names that passed, each with how often it did unless
    that is up to chance."""
    passed = collections.Counter(result["passed"])
    if sample := entry.get("sample"):
        numbered = re.compile(re.escape(sample["of"]).replace(re.escape("{}"), "([1-9][0-9]*)"))
        for name, times in result["passed"].items():
            if times == 1 and (match := numbered.fullmatch(name)) and int(match[1]) <= sample["to"]:
                del passed[name]
                passed[sample["of"]] += 1
    names = sorted(passed) if "repeats" in entry else sorted(passed.items())
    return hashlib.sha256(json.dumps(names).encode()).hexdigest()[:32]


def wrong_skips(result):
    """What is wrong with the conversations that did not run."""
    arguments = result["arguments"]
    excluded = {value for flag, value in zip(arguments, arguments[1:]) if flag == "-e"}
    ran = excluded.intersection(result["passed"]) | excluded.intersection(name for name, _ in result["failed"])
    wrong = [f"ran, but the list leaves it out: {name}" for name in sorted(ran)]
    if result["counts"]["SKIP"] != len(excluded):
        wrong.append(f"{result['counts']['SKIP']} conversations skipped, but the list leaves out {len(excluded)}")
    return wrong


def lost_refusals(result, required):
    """What is wrong with the conversations that must be refused."""
    names = {name for refusal in required for name in refusal["conversations"]}
    actual = collections.Counter((n, o) for n, o in result["failed"] if n in names)
    due = collections.Counter()
    for refusal in required:
        for name in refusal["conversations"]:
            due[name, refusal["outcome"]] += refusal.get("times", 1)
    return ([f"passed, but must be refused every time: {n}" for n in result["passed"] if n in names]
            + [f"not refused as required: {n}: {o}" for n, o in sorted((due - actual).elements())]
            + [f"instead of the required refusal: {n}: {o}" for n, o in sorted((actual - due).elements())])


def expectation(result, old, required):
    """What to expect from now on, with the reasons that still apply."""
    fixed = {name for refusal in required for name in refusal["conversations"]}
    reasons = {(n, f["outcome"]): (f["kind"], f["reason"]) for f in old.get("failures", ()) for n in f["conversations"]}
    grouped = {}
    for (name, outcome), times in collections.Counter((n, o) for n, o in result["failed"] if n not in fixed).items():
        grouped.setdefault((*reasons.get((name, outcome), ("known", "?")), outcome, times), []).append(name)
    new = {"pass": passes(result, old), "names": digest(result, old)}
    new.update({key: old[key] for key in ("whole", "repeats", "sample") if key in old})
    if grouped:
        new["failures"] = [{"kind": k, "reason": r, "outcome": o, **({"times": t} if t > 1 else {}), "conversations": c}
                           for (k, r, o, t), c in sorted(grouped.items())]
    return new


def judge(result, expected, required):
    """Returns the excused failures and everything that is wrong with the run
    of one script."""
    counts = result["counts"]
    wrong = []
    if broke_down(result):
        wrong.append(f"the script broke down: exit {result['code']}, {counts}")
    if expected is None:
        return [], wrong + lost_refusals(result, required) + ["there is no expectation for this script"]
    whole = expected.get("whole")
    if not counts["PASS"] and not whole:
        wrong.append("no conversation passed")
    if passes(result, expected) != expected["pass"]:
        wrong.append(f"{passes(result, expected)} conversations passed, expected {expected['pass']}")
    if digest(result, expected) != expected.get("names"):
        wrong.append(f"other conversations passed than expected: digest {digest(result, expected)}, expected {expected.get('names')}")
    wrong += wrong_skips(result)
    listed = collections.Counter()
    why = {}
    wrong += lost_refusals(result, required)
    fixed = {name for refusal in required for name in refusal["conversations"]}
    for failure in [*expected.get("failures", ()), *({"kind": "required", **refusal} for refusal in required)]:
        if fixed.intersection(failure["conversations"]) and failure["kind"] != "required":
            wrong.append(f"listed besides the required refusal: {failure['conversations'][:3]}")
        if failure["kind"] not in ("outside", "known", "required") or failure["reason"] in ("", "?"):
            wrong.append(f"no reason for {failure['conversations'][:3]}")
        for name in failure["conversations"]:
            if name == "sanity" and not whole:
                wrong.append("the sanity conversation cannot be excused")
            listed[name, failure["outcome"]] += failure.get("times", 1)
            why[name, failure["outcome"]] = f"{failure['kind']}: {failure['reason']}"
    actual = collections.Counter(map(tuple, result["failed"]))
    wrong += [f"unexpected failure: {n}: {o}" for n, o in sorted((actual - listed).elements()) if n not in fixed]
    wrong += [f"did not fail as listed: {n}: {o}" for n, o in sorted((listed - actual).elements()) if n not in fixed]
    return [(n, o, why[n, o]) for n, o in sorted((actual & listed).elements())], wrong


parser = argparse.ArgumentParser()
parser.add_argument("source")
parser.add_argument("python")
parser.add_argument("peer")
parser.add_argument("out")
parser.add_argument("--shard", default="0/1")
parser.add_argument("--jobs", type=int, default=6)
parser.add_argument("--only", default="")
parser.add_argument("--update", action="store_true")
parser.add_argument("--list")
parser.add_argument("--expected")
parser.add_argument("--commit", default=PINNED, help="what the checkout has to be; for selftest.py")
options = parser.parse_args()
if options.update and options.list and not options.expected:
    parser.error("--update with a --list of your own needs an --expected of your own, or it would drop the other scripts")
here = os.path.dirname(os.path.abspath(__file__))
options.list = options.list or os.path.join(here, "tlsfuzzer.json")
options.expected = options.expected or os.path.join(here, "tlsfuzzer-expected.json")

source = os.path.abspath(options.source)
python = os.path.abspath(options.python)


def git(*arguments):
    done = subprocess.run(["git", "-C", source, *arguments], capture_output=True, text=True)
    if done.returncode:
        sys.exit(f"{source} is not a checkout that can be verified: {done.stderr.strip()}")
    return done.stdout.strip()


# A directory inside another checkout would answer with that one's commit.
if os.path.realpath(git("rev-parse", "--show-toplevel")) != os.path.realpath(source):
    sys.exit(f"{source} is not the top of a checkout")
if (commit := git("rev-parse", "HEAD")) != options.commit:
    sys.exit(f"the tlsfuzzer checkout is {commit}, not {options.commit}")
# Its scripts import from there, so files that git does not know count too.
changed = [line for line in git("status", "--porcelain", "--untracked-files=all", "--ignored").splitlines() if not re.fullmatch(r"(?:!!|\?\?) (.*/)?__pycache__/(.*)", line)]
if changed:
    sys.exit("the tlsfuzzer checkout has changes:\n" + "\n".join(changed))
out = os.path.abspath(options.out)
if os.path.commonpath([os.path.realpath(out), os.path.realpath(source)]) == os.path.realpath(source):
    sys.exit("the out dir is inside the tlsfuzzer checkout, which has to stay as it is")
os.makedirs(out, exist_ok=True)
with open(options.list) as f:
    lists = json.load(f)
groups = lists["groups"]
required = lists.get("required", {})


with open(options.expected) as f:
    expected = json.load(f)
# The same script can run more than once.
keys, uses = [], collections.Counter()
for group in groups:
    for test in group["tests"]:
        name = test[0][len("test-"):-len(".py")]
        uses[name] += 1
        keys.append(name if uses[name] == 1 else f"{name}#{uses[name]}")


def start_server(flags):
    with open(server_log, "a") as log:
        server = subprocess.Popen(
            [os.path.abspath(options.peer), "server"] + flags,
            cwd=source, stdout=subprocess.PIPE, stderr=log, text=True)
    line = server.stdout.readline()
    match = re.match(r"listening on (\d+)", line)
    if not match:
        sys.exit("the server did not start: " + " ".join(flags))
    # Later lines describe handshakes; drain them or the server blocks.
    threading.Thread(target=lambda: [None for _ in server.stdout], daemon=True).start()
    return server, match[1]


def run(index, port, test, group):
    script, arguments = test[0], test[1:]
    started = time.monotonic()
    launcher = [os.path.abspath(__file__), "--as-gcm", "hello" if group.get("hello") else "names"] if group.get("gcm") else []
    path = os.path.join(out, f"{index:03}-{script[:-3]}.log")
    with open(path, "w") as log:
        try:
            code = subprocess.run(
                [python, *launcher, "scripts/" + script, "-p", port] + arguments,
                cwd=source, env=dict(os.environ, PYTHONPATH="."), stdin=subprocess.DEVNULL,
                stdout=log, stderr=subprocess.STDOUT, timeout=600).returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
    with open(path, errors="replace") as log:
        text = log.read()
    return dict(read_log(text), key=keys[index], test=" ".join(test), arguments=arguments, code=code, seconds=round(time.monotonic() - started), log=os.path.basename(path))


# Stopping this script must stop its server too.
signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))

# How Zig begins to report a crash.
CRASH = re.compile(r"panic: |^(Segmentation fault|Illegal instruction|Bus error|Arithmetic exception|General protection)", re.M)
server_log = os.path.join(out, "server.log")
log_start = os.path.getsize(server_log) if os.path.exists(server_log) else 0
shard, shards = map(int, options.shard.split("/"))
results = []
index = 0
for group in groups:
    chosen = []
    for test in group["tests"]:
        if index % shards == shard and options.only in test[0]:
            chosen.append((index, test))
        index += 1
    if not chosen:
        continue
    server, port = start_server(group["server"])
    try:
        with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
            jobs = [pool.submit(run, i, port, test, group) for i, test in chosen]
            results += [job.result() for job in jobs]
        # It goes on until it is stopped here, so any other end is a crash. One
        # that still writes its trace has at least begun with it.
        time.sleep(0.1)
        early = server.poll() is not None
        server.terminate()
        ended = server.wait(20)
        with open(server_log, errors="replace") as f:
            f.seek(log_start)
            if early or ended != -signal.SIGTERM or CRASH.search(f.read()):
                sys.exit(f"the server died with {ended}, see {server_log}")
    finally:
        server.kill()

if options.update:
    for r in results:
        refusals = required.get(r["key"], [])
        if not broke_down(r) and not lost_refusals(r, refusals) and not wrong_skips(r):
            expected[r["key"]] = expectation(r, expected.get(r["key"], {}), refusals)
    # In the order of the scripts, so that changes stay where they are.
    for key in sorted(expected.keys() - set(keys)):
        print(f"removed {key}: not a script of the list")
    expected = {key: expected[key] for key in keys if key in expected}
    replace(options.expected, json.dumps(expected, indent=1) + "\n")
bad = sorted((expected.keys() | required.keys()) - set(keys))
for key in bad:
    print(f"WRONG {key}: not a script of the list")
total = collections.Counter()
for r in results:
    excused, wrong = judge(r, expected.get(r["key"]), required.get(r["key"], []))
    total["passed"] += passes(r, expected.get(r["key"], {}))
    for name, outcome, reason in excused:
        total[reason.split(":")[0]] += 1
        print(f"excused {r['key']}: {name}: {outcome} ({reason})")
    if wrong:
        bad.append(r["key"])
        print(f"WRONG {r['key']}: {r['test'][:160]}, see {r['log']}")
        for line in wrong:
            print("    " + line)
print(f"{len(results)} scripts; conversations: {total['passed']} passed, {total['known']} known failures, "
      f"{total['outside']} outside the scope, {total['required']} required refusals; {len(bad)} scripts not as expected")
with open(os.path.join(out, f"results-{shard}.json"), "w") as f:
    json.dump(results, f, indent=1)
sys.exit(bool(bad) or not results)
