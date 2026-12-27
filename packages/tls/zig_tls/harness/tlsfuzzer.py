#!/usr/bin/env python3
"""Runs the scripts of tlsfuzzer.json against zig-tls-peer.

usage: tlsfuzzer.py <tlsfuzzer checkout> <python with tlslite-ng> <zig-tls-peer> <out dir>
                    [--shard I/N] [--jobs J] [--only TEXT]

Prints what did not pass and the totals. Logs and
results go to the out dir.

Most TLS 1.2 scripts name a CBC suite with DHE or RSA key transport while they
test something else. In groups marked "gcm" such names stand for ECDHE with
AES-128-GCM instead. Groups marked "hello" also get what that change needs:
the groups in a ClientHello that names none, and the ServerKeyExchange.

A conversation that fails and matches a pattern in "outside" needs a feature
that this library leaves out on purpose, or is wrong itself; it is counted
apart. "known" holds the patterns of failures that stay failures. Anything else
is unexpected, and only that makes the exit status 1. "scripts" gives the
reasons for whole scripts that are not run.
"""
import argparse
import concurrent.futures
import json
import os
import re
import runpy
import signal
import subprocess
import sys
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

    if sys.argv[2] == "hello":
        messages.ClientHelloGenerator.__init__ = hello_init
        runner.Runner.run = run_conversation
    sys.argv = sys.argv[3:]
    runpy.run_path(sys.argv[0], run_name="__main__")
    sys.exit(0)

parser = argparse.ArgumentParser()
parser.add_argument("source")
parser.add_argument("python")
parser.add_argument("peer")
parser.add_argument("out")
parser.add_argument("--shard", default="0/1")
parser.add_argument("--jobs", type=int, default=6)
parser.add_argument("--only", default="")
parser.add_argument("--list", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsfuzzer.json"))
options = parser.parse_args()

source = os.path.abspath(options.source)
python = os.path.abspath(options.python)
out = os.path.abspath(options.out)
os.makedirs(out, exist_ok=True)
with open(options.list) as f:
    lists = json.load(f)
groups = lists["groups"]


def start_server(flags):
    with open(os.path.join(out, "server.log"), "a") as log:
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
    counts = {}
    for name in ("SKIP", "PASS", "XFAIL", "FAIL", "XPASS"):
        found = re.findall(rf"^{name}: (\d+)", text, re.M)
        counts[name] = int(found[-1]) if found else 0
    failed = text.rsplit("FAILED:\n", 1)[1] if "FAILED:\n" in text else ""
    # Every script runs "sanity" first and last, so names can repeat.
    names = sorted(line.strip().strip("'\"") for line in failed.splitlines() if line.startswith("\t"))
    return {"test": " ".join(test), "code": code, "counts": counts, "failed": names, "seconds": round(time.monotonic() - started), "log": os.path.basename(path)}


# Stopping this script must stop its server too.
signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))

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
        if server.poll() is not None:
            sys.exit(f"the server died with {server.returncode}")
    finally:
        server.kill()

def matching(kind, name):
    return next((reason for pattern, reason in lists[kind].items() if re.search(pattern, name)), None)


total = {name: sum(r["counts"][name] for r in results) for name in ("PASS", "FAIL", "XFAIL", "XPASS", "SKIP")}
sorted_out = {"outside": 0, "known": 0, "unexpected": 0}
for r in results:
    script = r["test"].split()[0][len("test-"):-len(".py")]
    fresh = []
    for name in r["failed"]:
        kind = next((k for k in ("outside", "known") if matching(k, script + ": " + name)), "unexpected")
        sorted_out[kind] += 1
        if kind == "unexpected":
            fresh.append(name)
        if kind == "known":
            print(f"known failure: {script}: {name} ({matching(kind, script + ': ' + name)})")
    # A script that stops early names nothing.
    broken = r["code"] not in (0, 1) or len(r["failed"]) != r["counts"]["FAIL"] or not r["counts"]["PASS"] + r["counts"]["FAIL"]
    if broken:
        sorted_out["unexpected"] += 1
    if fresh or broken:
        print(f"UNEXPECTED {r['test'][:160]} (exit {r['code']}, {r['counts']['PASS']} pass, {r['counts']['FAIL']} fail) {r['log']}")
        for name in fresh[:12]:
            print("    " + name)
print(f"{len(results)} scripts; conversations: {total['PASS']} passed, {sorted_out['known']} known failures, "
      f"{sorted_out['unexpected']} unexpected failures, {sorted_out['outside']} outside the scope")
with open(os.path.join(out, f"results-{shard}.json"), "w") as f:
    json.dump(results, f, indent=1)
sys.exit(sorted_out["unexpected"] != 0 or not results)
