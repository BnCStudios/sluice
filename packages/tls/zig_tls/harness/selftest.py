#!/usr/bin/env python3
"""Feeds the scripts here doctored results and checks that they notice.

usage: python3 -I selftest.py [zig-tls-shim]

Needs bash, python3, timeout and openssl, and nothing to be built. With a shim
it also plays a broken QUIC peer to it.
"""
import ast
import collections
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SHIM = None


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="selftest-")
        self.addCleanup(shutil.rmtree, self.dir)

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def write(self, name, text, mode=0o644):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "w") as f:
            f.write(textwrap.dedent(text))
        os.chmod(self.path(name), mode)
        return self.path(name)

    def run_script(self, good, *command, shows=(), **environment):
        done = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.dir,
                              env=dict(os.environ, **environment), timeout=120)
        text = done.stdout + done.stderr
        self.assertEqual(done.returncode == 0, good, text)
        for part in shows:
            self.assertIn(part, text)
        return text


class Replace(Case):
    """How both scripts write a list."""

    def test_replace(self):
        for script in "baseline.py", "tlsfuzzer.py":
            with open(os.path.join(HERE, script)) as f:
                source = f.read()
            function, = [part for part in ast.parse(source).body if isinstance(part, ast.FunctionDef) and part.name == "replace"]
            places = {"os": os, "tempfile": tempfile}
            exec(ast.unparse(function), places)
            replace, path = places["replace"], self.write("lists/list.txt", "old\n")

            def content():
                self.assertEqual(os.listdir(self.path("lists")), ["list.txt"])
                with open(path) as f:
                    return f.read()

            with self.assertRaises(UnicodeEncodeError):
                replace(path, "a" * 100000 + "\udc00")
            self.assertEqual(content(), "old\n")
            # A second, longer update while the first one is about to end.
            plain = os.replace

            def overtaken(new, old):
                os.replace = plain
                replace(path, "second\n" * 9)
                with open(path) as f:
                    self.assertEqual(f.read(), "second\n" * 9)
                plain(new, old)

            os.replace = overtaken
            try:
                replace(path, "first\n")
            finally:
                os.replace = plain
            self.assertEqual(content(), "first\n")

            # The mode of the old file stays, a new one follows the umask.
            for mode in 0o600, 0o640:
                os.chmod(path, mode)
                replace(path, "x\n")
                self.assertEqual(os.stat(path).st_mode & 0o777, mode)
            for mask in 0o077, 0o022:
                os.unlink(path)
                before = os.umask(mask)
                try:
                    replace(path, "x\n")
                finally:
                    os.umask(before)
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o666 & ~mask)


class Bogo(Case):
    """bogo.sh with a runner that only pretends."""

    LIST = """\
        # A comment.
        FAIL A-Known [bad error (wanted X, got Y/Z), remote error: illegal parameter, exit status 1]  # an old difference
        PASS A-One
        SKIP A-Two
        PASS B-One
        """
    GOOD = {"A-Known": "FAIL", "A-One": "PASS", "A-Two": "SKIP", "B-One": "PASS"}
    LOG = "FAILED (A-Known)\nbad error (wanted ':X:' / ''): local error 'remote error: illegal parameter', child error 'exit status 1', stdout:\n"
    LOG += "\nstderr:\nSSL error: 1\n77:error:100000df:SSL routines:OPENSSL_internal:Y:zig_tls:0:\n78:error:10000100:SSL routines:OPENSSL_internal:Z:zig_tls:0:\n"
    HOW = "[bad error (wanted X, got Y/Z), remote error: illegal parameter, exit status 1]"

    def setUp(self):
        super().setUp()
        for name in ("bogo.sh", "baseline.py", "bogo.json"):
            shutil.copy(os.path.join(HERE, name), self.dir)
        self.write("bogo-zig.txt", self.LIST)
        self.write("source/ssl/test/runner/none", "")
        self.write("shim", "", 0o755)

    def bogo(self, good, results, *flags, status=None, log=LOG, end="", shows=(), **environment):
        report = {"interrupted": False, "tests": {name: {"actual": result} for name, result in (results or {}).items()}}
        if status is None:
            status = int("FAIL" in (results or {}).values())
        runner = self.write("runner", f"""\
            #!/usr/bin/env python3
            import os, sys, time
            print({log!r}, flush=True)
            if {results is not None}:
                with open(sys.argv[sys.argv.index("-json-output") + 1], "w") as f:
                    f.write({json.dumps(report)!r})
            {end}
            sys.exit({status})
            """, 0o755)
        return self.run_script(good, "bash", self.path("bogo.sh"), "source", "shim", "zig", "out", *flags, shows=shows, RUNNER=os.path.basename(runner), **environment)

    def test_expected(self):
        self.bogo(True, self.GOOD, shows=[f"known FAIL {self.HOW}: A-Known (an old difference)"])

    def test_only_skips(self):
        self.bogo(False, dict.fromkeys(self.GOOD, "SKIP"), shows=["no test passed"])

    def test_only_skips_as_listed(self):
        self.write("bogo-zig.txt", "SKIP A-Two\n")
        self.bogo(False, {"A-Two": "SKIP"}, shows=["no test passed"])

    def test_no_tests(self):
        self.bogo(False, {})

    def test_pass_becomes_skip(self):
        self.bogo(False, {**self.GOOD, "B-One": "SKIP"}, shows=["CHANGED B-One: expected PASS, got SKIP"])

    def test_skip_becomes_pass(self):
        self.bogo(False, {**self.GOOD, "A-Two": "PASS"}, shows=["FIXED A-Two"])

    def test_known_failure_passes(self):
        self.bogo(False, {**self.GOOD, "A-Known": "PASS"}, shows=["FIXED A-Known"])

    def test_known_failure_changes(self):
        log = self.LOG.replace("bad error (wanted ':X:' / '')", "unexpected success").replace("remote error: illegal parameter", "none")
        self.bogo(False, self.GOOD, log=log, shows=["got FAIL [unexpected success, none, exit status 1]"])
        self.bogo(False, self.GOOD, log=self.LOG.replace("exit status 1", "none"), shows=["got FAIL [bad error (wanted X, got Y/Z), remote error: illegal parameter, none]"])

    def test_shim_breaks_down(self):
        # The same failure otherwise, and also where any failure is allowed.
        for listed in self.LIST, self.LIST.replace(" " + self.HOW, ""):
            self.write("bogo-zig.txt", listed)
            self.bogo(True, self.GOOD)
            for child in "exit status 90", "exit status 2", "signal: aborted":
                self.bogo(False, self.GOOD, log=self.LOG.replace("exit status 1", child), shows=[f"the shim of A-Known broke down: {child}"])

    def test_failures_stay_apart(self):
        unclear = "FAILED (A-Known)\nsomething else\n"
        both = {**self.GOOD, "B-One": "FAIL"}
        self.bogo(False, both, log=unclear + self.LOG.replace("A-Known", "B-One"), shows=["the log does not tell how A-Known failed"])
        self.bogo(False, both, log=self.LOG + self.LOG.replace("A-Known", "B-One").replace("bad error", "worse"),
                  shows=[f"known FAIL {self.HOW}: A-Known", "CHANGED B-One: expected PASS, got FAIL [worse (wanted X,"])

    def test_new_failure(self):
        self.bogo(False, {**self.GOOD, "B-One": "FAIL"}, log=self.LOG + self.LOG.replace("A-Known", "B-One"), shows=["CHANGED B-One"])

    def test_missing(self):
        self.bogo(False, {n: r for n, r in self.GOOD.items() if n != "B-One"}, shows=["MISSING B-One"])

    def test_new(self):
        self.bogo(False, {**self.GOOD, "C-One": "PASS"}, shows=["NEW C-One"])

    def test_runner_crashes_early(self):
        self.bogo(False, None, status=2, shows=["exit status 2"])

    def test_runner_crashes_after_its_report(self):
        self.bogo(False, self.GOOD, status=2, shows=["status 2, which its results do not explain"])

    def test_runner_fails_without_a_failed_test(self):
        self.write("bogo-zig.txt", "PASS B-One\n")
        self.bogo(True, {"B-One": "PASS"})
        self.bogo(False, {"B-One": "PASS"}, status=1)

    def test_runner_is_killed(self):
        self.bogo(False, self.GOOD, end="os.kill(os.getpid(), 9)", shows=["status 137"])

    def test_runner_hangs(self):
        self.bogo(False, self.GOOD, end="time.sleep(60)", shows=["status 124"], TIMEOUT="1")

    def test_old_results_do_not_count(self):
        self.bogo(True, self.GOOD)
        self.bogo(False, None, status=0)

    def test_other_run_in_the_same_place(self):
        other = "\n".join(f"open({self.path('out', 'bogo-zig.' + kind)!r}, 'w').write('of another run')" for kind in ("json", "log"))
        self.bogo(True, self.GOOD, end=textwrap.indent(other, " " * 12).strip())
        self.assertEqual(sorted(os.listdir(self.path("out"))), ["bogo-zig.json", "bogo-zig.log"])
        with open(self.path("out", "bogo-zig.log")) as f:
            self.assertEqual(f.read().strip(), self.LOG.strip())

    def test_second_attempt(self):
        self.bogo(False, self.GOOD, log=self.LOG + "Retrying B-One (signal: aborted)\n", shows=["B-One (signal: aborted)"])

    def test_failure_needs_a_reason(self):
        for reason in ("", "  # ?"):
            self.write("bogo-zig.txt", self.LIST.replace("  # an old difference", reason))
            self.bogo(False, self.GOOD, shows=["NO REASON"])

    def test_only(self):
        some = {n: r for n, r in self.GOOD.items() if n.startswith("A-")}
        self.bogo(True, some, "--only", "A-*")
        self.bogo(False, {**some, "A-One": "SKIP"}, "--only", "A-*")
        self.bogo(False, {n: r for n, r in some.items() if n != "A-Two"}, "--only", "A-*", shows=["MISSING A-Two"])
        self.bogo(False, some, "--only", "A-*;B-*", shows=["MISSING B-One"])
        self.bogo(False, {}, "--only", "X-*")
        self.bogo(False, some, "--only", "")

    def test_other_reason(self):
        # The same alert, but for another reason than the list excuses.
        self.bogo(False, self.GOOD, log=self.LOG.replace(":Y:", ":W:"), shows=["got FAIL [bad error (wanted X, got W/Z)"])
        self.bogo(False, self.GOOD, log=self.LOG.replace("':X:'", "':V:'"), shows=["got FAIL [bad error (wanted V, got Y/Z)"])
        self.bogo(False, self.GOOD, log=self.LOG.split("\nstderr:")[0], shows=["got FAIL [bad error (wanted X, got none)"])

    def test_no_loose_errors(self):
        # That flag would hide every wrong reason.
        with open(os.path.join(HERE, "bogo.sh")) as f:
            self.assertNotIn("loose-errors", f.read())

    def test_race(self):
        listed = self.LIST.replace(f"FAIL A-Known {self.HOW}", "FAIL|PARTIAL A-Known")
        self.write("bogo-zig.txt", listed)
        self.bogo(True, self.GOOD)
        self.bogo(True, self.GOOD, "--update")
        with open(self.path("bogo-zig.txt")) as f:
            self.assertIn("FAIL|PARTIAL A-Known  # an old difference\n", f.read())
        self.bogo(False, {**self.GOOD, "A-Known": "PASS"}, shows=["FIXED A-Known"])
        self.bogo(False, {n: r for n, r in self.GOOD.items() if n != "A-Known"}, shows=["MISSING A-Known"])
        self.write("bogo-zig.txt", listed.replace("PARTIAL", "PASS"))
        self.bogo(False, self.GOOD, shows=["cannot read"])

    def test_no_list(self):
        os.remove(self.path("bogo-zig.txt"))
        self.bogo(False, self.GOOD, shows=["there is no list"])

    def test_update(self):
        self.bogo(True, {"A-One": "PASS", "A-New": "SKIP"}, "--only", "A-*", "--update")
        with open(self.path("bogo-zig.txt")) as f:
            self.assertEqual(f.read(), "# A comment.\nSKIP A-New\nPASS A-One\nPASS B-One\n")
        self.bogo(False, {**self.GOOD, "B-One": "PASS"}, "--update", shows=["NO REASON"])

    def test_update_names_the_lists_that_include_it(self):
        self.assertNotIn("run these again", self.bogo(True, self.GOOD, "--update"))
        self.write("bogo-b.txt", "include bogo-zig.txt\n")
        self.write("bogo-a.txt", "include   ./bogo-b.txt \n")
        self.write("bogo-c.txt", "include bogo-zigzag.txt\n")
        self.bogo(True, self.GOOD, "--update", shows=["run these again, which include it: bogo-a.txt, bogo-b.txt\n"])

    def test_include(self):
        os.rename(self.path("bogo-zig.txt"), self.path("base.txt"))
        lines = "include base.txt\nPASS A-Known\nABSENT A-Two\n"
        self.write("bogo-zig.txt", lines)
        results = {"A-Known": "PASS", "A-One": "PASS", "B-One": "PASS"}
        self.bogo(True, results)
        self.bogo(True, results, "--update")
        with open(self.path("bogo-zig.txt")) as f:
            self.assertEqual(sorted(f.read().splitlines()), sorted(lines.splitlines()))
        self.bogo(False, self.GOOD)


class Anvil(Case):
    """anvil.sh with a container that runs its commands right here, with a
    peer and a TLS-Anvil that only pretend."""

    PODMAN = """\
        #!/usr/bin/env python3
        import os, sys
        at = sys.argv.index("-c")
        run = sys.argv[at + 1]
        os.environ["OUT"], = [text.removesuffix(":/output") for text in sys.argv if text.endswith(":/output")]
        for path, real in ("/w/", "./"), ("/output", os.environ["OUT"]), ("/tmp/connect", "./connect"):
            run = run.replace(path, real)
        os.environ["PATH"] = os.getcwd() + "/bin:" + os.environ["PATH"]
        os.execvp("bash", ["bash", "-c", run] + sys.argv[at + 2:])
        """

    GOOD = {"One.a": "STRICTLY_SUCCEEDED", "One.b": "FULLY_FAILED", "One.c": "DISABLED", "One.d": "CONCEPTUALLY_SUCCEEDED", "One.e": "STRICTLY_SUCCEEDED"}

    def anvil(self, good, results, status=0, finished=None, role="server", peer="echo listening; exec sleep 60", then="", shows=(), listed="PASS One.a\nFAIL One.b [why]  # known\nDISABLED One.c\nCONCEPTUAL One.d\nPASS One.e\n"):
        for name in ("anvil.sh", "baseline.py"):
            shutil.copy(os.path.join(HERE, name), self.dir)
        self.write(f"anvil-{role}.txt", listed)
        self.write("file", "")
        self.write("peer", f"#!/bin/sh\n{peer}\n", 0o755)
        shutil.rmtree(self.path("ready"), ignore_errors=True)
        for name, result in results.items():
            kind, method = name.split(".")
            test = {"TestClass": "de.rub.nds.tlstest.suite.tests." + kind, "TestMethod": method, "Result": result, "FailedReason": "why ==> x", "TestCases": []}
            self.write(f"ready/results/{name}/_testRun.json", json.dumps(test))
        count = len(results)
        report = {"TotalTests": count, "FinishedTests": count if finished is None else finished, "TestSuiteErrorTests": 0}
        self.write("ready/report.json", json.dumps(report))
        connect = "./connect; ./connect\n" if role == "client" else ""
        self.write("bin/java", f"#!/bin/sh\n{connect}cp -r ready $OUT/results\n{then}\nexit {status}\n", 0o755)
        self.run_script(good, "bash", self.path("anvil.sh"), role, "peer", "file", "file", "out", shows=shows, PODMAN=self.write("podman", self.PODMAN, 0o755))

    def test_all(self):
        self.anvil(True, self.GOOD, shows=["known FAIL [why]: One.b (known)"])
        self.anvil(False, {**self.GOOD, "One.a": "PARTIALLY_FAILED"}, shows=["CHANGED One.a"])
        self.anvil(False, {**self.GOOD, "One.a": "DISABLED"}, shows=["CHANGED One.a"])
        self.anvil(False, dict.fromkeys(self.GOOD, "DISABLED"), shows=["no test passed"])
        self.anvil(False, {**self.GOOD, "One.b": "STRICTLY_SUCCEEDED"}, shows=["FIXED One.b"])
        self.anvil(False, {n: r for n, r in self.GOOD.items() if n != "One.c"}, shows=["MISSING One.c"])
        self.anvil(False, self.GOOD, status=1, shows=["ended with status 1"])
        self.anvil(False, self.GOOD, finished=2, shows=["2 of 5 tests finished"])

    def test_server_ends(self):
        self.anvil(False, self.GOOD, peer="echo listening; echo $$ > pid; exec sleep 60", then="kill -9 $(cat pid)", shows=["the peer ended with status 137"])
        self.anvil(False, self.GOOD, peer="echo listening", shows=["the peer ended with status 0"])
        self.anvil(False, self.GOOD, peer="echo thread 1 panic: oh; exec sleep 60", shows=["the peer crashed"])
        self.anvil(True, self.GOOD)

    def test_other_run_in_the_same_place(self):
        self.anvil(True, self.GOOD, then="rm -rf out/results; mkdir out/results; echo 9 > out/ended; : > out/peer.log")
        self.assertEqual(sorted(os.listdir(self.path("out"))), ["anvil.log", "peer.log", "results"])

    def test_client_ends(self):
        self.anvil(True, self.GOOD, role="client", peer="echo refused; exit 1")
        self.anvil(False, self.GOOD, role="client", peer="echo refused; kill -9 $$", shows=["the peer ended with status 137"])


def digest(passed, repeats=False):
    names = sorted(set(passed)) if repeats else sorted([name, times] for name, times in collections.Counter(passed).items())
    return hashlib.sha256(json.dumps(names).encode()).hexdigest()[:32]


class Tlsfuzzer(Case):
    """tlsfuzzer.py with a script that prints a prepared log."""

    PASSED = ["sanity", "sanity", "one"]
    REFUSED = {"insecure renegotiation": 'AssertionError: Unexpected message from peer: Alert(fatal, no_renegotiation)'}
    EXPECTED = {"a": {"pass": 3, "names": digest(PASSED), "failures": [
        {"kind": "outside", "reason": "never", "outcome": REFUSED["insecure renegotiation"], "conversations": ["insecure renegotiation"]}]}}

    def fuzz(self, good, passed=PASSED, failed=REFUSED, expected=EXPECTED, *flags, shows=(), end="", fail_count=None, status=None, peer="time.sleep(60)", required=None, arguments=(), skipped=0, commit=None):
        self.write("peer", f"#!/usr/bin/env python3\nimport os, time\nprint('listening on 1', flush=True)\n{peer}\n", 0o755)
        log = "".join(f"{name} ...\nOK\n\n" for name in passed)
        log += "".join(f"{name} ...\nError encountered\nError while processing\nTraceback (most recent call last):\n  File \"x\", line 1\n    raise\n{error}\n\n" for name, error in failed.items())
        log += f"Test end\nTOTAL: 9\nSKIP: {skipped}\nPASS: {len(passed)}\nXFAIL: 0\nFAIL: {len(failed) if fail_count is None else fail_count}\nXPASS: 0\n"
        log += "FAILED:\n\t" + "\n\t".join(map(repr, failed)) + "\n" if failed else ""
        self.write("checkout/scripts/test-a.py", f"import os, sys, time\nprint({log!r}, flush=True)\n{end}\nsys.exit({int(bool(failed)) if status is None else status})\n")
        self.write("list.json", json.dumps({"scripts": {}, "required": required or {}, "groups": [{"server": [], "tests": [["test-a.py", *arguments]]}]}))
        self.write("expected.json", json.dumps(expected))
        self.git("init", "-q")
        self.git("add", "scripts")
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.run_script(good, sys.executable, "-I", os.path.join(HERE, "tlsfuzzer.py"), self.path("checkout"), sys.executable, "peer", "out",
                               "--list", "list.json", "--expected", "expected.json", "--commit", commit or self.git("rev-parse", "HEAD"), *flags, shows=shows)

    def git(self, *arguments):
        done = subprocess.run(["git", "-c", "user.name=x", "-c", "user.email=x", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *arguments],
                              cwd=self.path("checkout"), check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def variant(self, **changes):
        return {"a": {**self.EXPECTED["a"], **changes}}

    def test_expected(self):
        self.fuzz(True, shows=["excused a: insecure renegotiation: AssertionError", "(outside: never)"])

    def test_renegotiation_is_accepted(self):
        self.fuzz(False, self.PASSED + ["insecure renegotiation"], {}, shows=["did not fail as listed: insecure renegotiation"])

    def test_other_outcome(self):
        self.fuzz(False, failed={"insecure renegotiation": "AssertionError: Timeout when waiting for peer message"},
                  shows=["unexpected failure: insecure renegotiation: AssertionError: Timeout"])

    def test_new_failure(self):
        self.fuzz(False, failed={**self.REFUSED, "two": "AssertionError: x"}, shows=["unexpected failure: two"])

    def test_listed_failure_is_gone(self):
        self.fuzz(False, failed={}, shows=["did not fail as listed"])

    def test_passing_conversation_is_gone(self):
        self.fuzz(False, self.PASSED[:2], shows=["2 conversations passed, expected 3"])

    def test_another_conversation_passes(self):
        # As many as before, but not the same ones.
        self.fuzz(False, ["sanity", "sanity", "two"], shows=["other conversations passed than expected"])
        self.fuzz(False, ["sanity", "one", "one"], shows=["other conversations passed than expected"])
        self.fuzz(True, ["one", "sanity", "sanity"])
        self.fuzz(False, expected={"a": {key: value for key, value in self.EXPECTED["a"].items() if key != "names"}}, shows=["expected None"])
        once = self.variant(**{"pass": 2}, names=digest(self.PASSED, True), repeats="until it is lucky")
        self.fuzz(False, ["sanity", "two", "two"], expected=once, shows=["other conversations passed than expected"])

    def test_skipped_conversations(self):
        left_out = ["-e", "three", "-e", "four"]
        self.fuzz(True, arguments=left_out, skipped=2)
        self.fuzz(False, arguments=left_out, skipped=1, shows=["1 conversations skipped, but the list leaves out 2"])
        self.fuzz(False, skipped=1, shows=["1 conversations skipped, but the list leaves out 0"])
        # As many as listed, but one of them ran.
        self.fuzz(False, arguments=["-e", "three", "-e", "one"], skipped=2, shows=["ran, but the list leaves it out: one"])

    def test_repeated_names(self):
        """Some scripts print the names of what they repeat in another way."""
        for form in '"%s" repeat 0', '"%s" repeat 0...':
            names = [form % name for name in self.PASSED]
            log = "".join(f"{name}\nOK\n\n" for name in names) + "Test end\nPASS: 3\n"
            expected = {"a": {"pass": 3, "names": digest(self.PASSED)}}
            self.fuzz(True, [], {}, expected, end=f"print({log!r})")

    def test_passes_without_a_name(self):
        self.fuzz(False, end="print('PASS: 4')", shows=["the script broke down"])

    def test_checkout(self):
        self.fuzz(False, commit="0" * 40, shows=["the tlsfuzzer checkout is ", "not " + "0" * 40])
        self.fuzz(True)
        command = [sys.executable, "-I", os.path.join(HERE, "tlsfuzzer.py"), self.path("checkout"), sys.executable, "peer", "out", "--list", "list.json", "--expected", "expected.json"]
        self.run_script(False, *command, shows=["not 51aad6e9ae42f5b045fa9b76129fe0746631784d"])
        with open(self.path("checkout/scripts/test-a.py"), "a") as f:
            f.write("# changed\n")
        self.run_script(False, *command, "--commit", self.git("rev-parse", "HEAD"), shows=["the tlsfuzzer checkout has changes"])
        self.git("checkout", "-q", ".")
        self.run_script(True, *command, "--commit", self.git("rev-parse", "HEAD"))
        self.write("checkout/tlsfuzzer/__pycache__/a.pyc", "")
        self.run_script(True, *command, "--commit", self.git("rev-parse", "HEAD"))
        for ignored in "", "json.py\n":
            self.write("checkout/.git/info/exclude", ignored)
            self.write("checkout/json.py", "")
            self.run_script(False, *command, "--commit", self.git("rev-parse", "HEAD"), shows=["the tlsfuzzer checkout has changes", "json.py"])
            os.remove(self.path("checkout/json.py"))
        inside = [self.path("checkout/out") if part == "out" else part for part in command]
        self.run_script(False, *inside, "--commit", self.git("rev-parse", "HEAD"), shows=["the out dir is inside the tlsfuzzer checkout"])
        shutil.rmtree(self.path("checkout/.git"))
        self.run_script(False, *command, shows=["is not a checkout that can be verified"])

    def test_repeats(self):
        often = self.PASSED + ["one"] * 5
        self.fuzz(False, often, shows=["8 conversations passed, expected 3"])
        once = self.variant(**{"pass": 2}, names=digest(self.PASSED, True), repeats="until it is lucky")
        self.fuzz(True, often, expected=once)
        self.fuzz(True, expected=once)
        self.fuzz(False, ["sanity"] * 2, expected=once, shows=["1 conversations passed, expected 2"])

    def test_sample(self):
        some = self.variant(sample={"of": "n: {}", "to": 9}, names=digest(["sanity", "sanity", "n: {}", "n: {}"]), **{"pass": 4})
        control = ["sanity"] * 2
        for numbers in ("n: 1", "n: 9"), ("n: 4", "n: 2"):
            self.fuzz(True, [*control, *numbers], expected=some)
        for numbers in ("n: 1", "n: 1"), ("n: 1", "n: 10"), ("n: 1", "n: 0"), ("n: 1", "m: 2"):
            self.fuzz(False, [*control, *numbers], expected=some, shows=["other conversations passed than expected"])
        self.fuzz(False, [*control, "n: 1"], expected=some, shows=["3 conversations passed, expected 4"])

    def test_nothing_passes(self):
        nothing = self.variant(**{"pass": 0}, names=digest([]))
        self.fuzz(False, [], expected=nothing, shows=["no conversation passed"])
        nothing["a"]["whole"] = "not for us"
        self.fuzz(True, [], expected=nothing)

    def test_sanity_is_not_excused(self):
        failures = [{"kind": "known", "reason": "really", "outcome": "AssertionError: x", "conversations": ["sanity"]}]
        self.fuzz(False, ["one"], {"sanity": "AssertionError: x"}, self.variant(**{"pass": 1}, names=digest(["one"]), failures=failures), shows=["the sanity conversation cannot be excused"])

    def test_reasons(self):
        failures = [{**self.EXPECTED["a"]["failures"][0], "reason": "?"}]
        self.fuzz(False, expected=self.variant(failures=failures), shows=["no reason for"])

    def test_script_breaks(self):
        self.fuzz(False, end="os.kill(os.getpid(), 9)", shows=["the script broke down"])
        self.fuzz(False, fail_count=2, shows=["the script broke down"])

    def test_status_without_its_failures(self):
        clean = {"a": {"pass": 3, "names": digest(self.PASSED)}}
        self.fuzz(True, failed={}, expected=clean)
        self.fuzz(False, failed={}, expected=clean, status=1, shows=["the script broke down: exit 1"])
        self.fuzz(False, status=0, shows=["the script broke down: exit 0"])

    def test_server_dies(self):
        self.fuzz(True)
        self.fuzz(False, peer="os.abort()", end="time.sleep(1)", shows=["the server died with -6"])
        self.fuzz(False, peer="os.kill(os.getpid(), 15)", end="time.sleep(1)", shows=["the server died with -15"])
        self.fuzz(False, peer="os.write(2, b'thread 1 panic: oh'); time.sleep(60)", shows=["the server died with -15"])

    def test_last_exception_counts(self):
        def chained(last):
            return ("TimeoutError: timed out\n\nDuring handling of the above exception, another exception occurred:\n\n"
                    f"Traceback (most recent call last):\n  File \"x\", line 2\n{last}\n\nand more\n")

        expected = self.variant(failures=[{**self.EXPECTED["a"]["failures"][0], "outcome": "AssertionError: x"}])
        for more in {}, {"two": "ValueError: y"}:  # last and not last in the log
            failures = expected["a"]["failures"] + [{"kind": "known", "reason": "so", "outcome": e, "conversations": [n]} for n, e in more.items()]
            self.fuzz(True, failed={"insecure renegotiation": chained("AssertionError: x"), **more}, expected=self.variant(failures=failures))
            self.fuzz(False, failed={"insecure renegotiation": chained("RuntimeError: x"), **more}, expected=self.variant(failures=failures),
                      shows=["unexpected failure: insecure renegotiation: RuntimeError: x"])

    def updated(self):
        with open(self.path("expected.json")) as f:
            return json.load(f)

    def test_update(self):
        changed = {"insecure renegotiation": "AssertionError: other"}
        self.fuzz(False, self.PASSED, changed, self.EXPECTED, "--update", shows=["no reason for"])
        self.assertEqual(self.updated()["a"]["failures"], [{"kind": "known", "reason": "?", "outcome": "AssertionError: other", "conversations": ["insecure renegotiation"]}])
        # A script that is no longer in the list leaves nothing behind.
        self.fuzz(True, self.PASSED, self.REFUSED, {**self.EXPECTED, "b": {"pass": 1}}, "--update", shows=["removed b: not a script of the list"])
        self.assertEqual(self.updated(), self.EXPECTED)

    def test_required_refusal(self):
        name, outcome = "insecure renegotiation", self.REFUSED["insecure renegotiation"]
        required = {"a": [{"reason": "never", "outcome": outcome, "conversations": [name]}]}
        plain = {"a": {"pass": 3, "names": digest(self.PASSED)}}
        for flags in (), ("--update",):
            self.fuzz(True, self.PASSED, self.REFUSED, plain, *flags, required=required, shows=["(required: never)", "1 required refusals"])
            self.assertEqual(self.updated(), plain)
            # Accepted, refused in another way, and gone.
            self.fuzz(False, self.PASSED + [name], {}, plain, *flags, required=required, shows=[f"not refused as required: {name}"])
            self.assertEqual(self.updated(), plain)
            self.fuzz(False, self.PASSED, {name: "AssertionError: Timeout"}, plain, *flags, required=required, shows=[f"instead of the required refusal: {name}: AssertionError: Timeout"])
            self.assertEqual(self.updated(), plain)
            self.fuzz(False, self.PASSED, {}, plain, *flags, required=required, shows=[f"not refused as required: {name}"])
            self.assertEqual(self.updated(), plain)
            # Refused once, but accepted another time.
            self.fuzz(False, self.PASSED + [name], self.REFUSED, plain, *flags, required=required, shows=[f"passed, but must be refused every time: {name}"])
            self.assertEqual(self.updated(), plain)
        self.fuzz(False, self.PASSED, self.REFUSED, self.EXPECTED, required=required, shows=["listed besides the required refusal"])
        self.fuzz(False, expected=self.EXPECTED, required={"b": required["a"]}, shows=["WRONG b: not a script of the list"])
        self.fuzz(False, required={"a": [{**required["a"][0], "reason": "?"}]}, expected=plain, shows=["no reason for"])

    def test_required_table(self):
        # A renegotiation, an old version or SHA-1 cannot slip in by --update.
        with open(os.path.join(HERE, "tlsfuzzer.json")) as f:
            required = json.load(f)["required"]
        names = {(script, name) for script, refusals in required.items() for refusal in refusals for name in refusal["conversations"]}
        for one in (("legacy-renegotiation", "insecure (legacy) renegotiation with incomplete GET"),
                    ("renegotiation-disabled", "try insecure (legacy) renegotiation with incomplete GET"),
                    ("extended-master-secret-extension", "extended master secret with renegotiation"),
                    ("serverhello-random", "Protocol (3, 1)"), ("signature-algorithms", "explicit SHA-1+RSA/ECDSA")):
            self.assertIn(one, names)

    def test_update_with_another_list(self):
        self.fuzz(True)
        script = shutil.copy(os.path.join(HERE, "tlsfuzzer.py"), self.dir)
        shutil.copy(self.path("expected.json"), self.path("tlsfuzzer-expected.json"))
        command = [sys.executable, "-I", script, self.path("checkout"), sys.executable, "peer", "out", "--list", "list.json", "--commit", self.git("rev-parse", "HEAD")]
        self.run_script(True, *command)
        self.run_script(False, *command, "--update", shows=["needs an --expected of your own"])

    def test_update_keeps_what_broke_down(self):
        self.fuzz(False, [], {}, self.EXPECTED, "--update", shows=["the script broke down"])
        self.assertEqual(self.updated(), self.EXPECTED)
        self.fuzz(False, self.PASSED[:1], {}, self.EXPECTED, "--update", end="os.kill(os.getpid(), 9)", shows=["the script broke down"])
        self.assertEqual(self.updated(), self.EXPECTED)
        self.fuzz(False, ["sanity", "sanity", "two"], self.REFUSED, self.EXPECTED, "--update", skipped=1, shows=["1 conversations skipped"])
        self.assertEqual(self.updated(), self.EXPECTED)

    def test_no_expectation(self):
        self.fuzz(False, expected={}, shows=["there is no expectation"])
        self.fuzz(False, expected={**self.EXPECTED, "b": {"pass": 1}}, shows=["WRONG b: not a script of the list"])

    def test_nothing_runs(self):
        self.fuzz(False, self.PASSED, self.REFUSED, self.EXPECTED, "--only", "other")


class Oracle(Case):
    """oracle.py with two peers that print prepared traces."""

    MANIFEST = {
        "cases": ["io/{tls12,tls13}/{0-1}", "io/rekey/a", "swap/resumed", "x509/{server,client}/{tls12,tls13}/good"],
        "ends": [{"cases": ["swap/resumed"], "lines": ["again, with a session: true", "client handshake 1", "client peer=server-one verdict=0 resumed=1"]}],
        "obtains": ["swap/"], "rekeys": ["io/rekey/"],
    }
    GOOD = {
        "io/tls12/0": ["a"], "io/tls12/1": ["a"], "io/tls13/0": ["a"], "io/tls13/1": ["a"],
        "io/rekey/a": ["1 rekey 0 -> 1 pending=0", "2 peer rekeys 1 -> 1"],
        "swap/resumed": ["client handshake 1", "server handshake 1", "client peer=server-one verdict=0 resumed=0", "again, with a session: true",
                         "client handshake 1", "server handshake 1", "client peer=server-one verdict=0 resumed=1"],
        **{f"x509/{role}/{version}/good": ["client handshake 1", "server handshake 1", "accepted"] for role in ("server", "client") for version in ("tls12", "tls13")},
    }

    def oracle(self, good, reference, zig=None, *flags, shows=(), manifest=MANIFEST):
        script = shutil.copy(os.path.join(HERE, "oracle.py"), self.dir)
        self.write("oracle.json", json.dumps({"zig": [], "go": [], "openssl": []}))
        self.write("oracle-manifest.json", json.dumps(manifest))
        for name, cases in ("reference", reference), ("zig", zig or reference):
            text = "seed 1\n" + "".join(f"case {case}\n" + "".join(f"  {line}\n" for line in seen) for case, seen in cases.items()) + f"ran {len(cases)}\n"
            self.write(name, f"#!/usr/bin/env python3\nprint({text!r}, end='')\n", 0o755)
        self.write("corpus", """\
            #!/usr/bin/env python3
            import sys
            if sys.argv[1] == "make":
                open(sys.argv[2] + "/corpus.tsv", "w").write("good\\tone.test\\tx\\ty\\tz\\n")
            else:
                print("server/good\\taccepted\\t\\nclient/good\\taccepted\\t")
            """, 0o755)
        openssl = self.write("openssl", "#!/bin/sh\nexit 0\n", 0o755)
        self.run_script(good, sys.executable, "-I", script, *map(self.path, ("reference", "zig", "corpus", "out")), "--openssl", openssl, *flags, shows=shows)

    def changed(self, case, *lines):
        return {**self.GOOD, case: list(lines)}

    def without(self, case):
        return {name: seen for name, seen in self.GOOD.items() if name != case}

    def test_good(self):
        self.oracle(True, self.GOOD, shows=["0 problems"])
        self.oracle(True, {name: seen for name, seen in self.GOOD.items() if "tls13" in name}, None, "--only", "tls13")

    def test_both_leave_out_a_case(self):
        for case in "io/tls13/1", "swap/resumed", "x509/client/tls12/good":
            self.oracle(False, self.without(case), shows=["aws-lc: 1 cases did not run", "zig: 1 cases did not run", case])

    def test_another_case_takes_its_place(self):
        self.oracle(False, {**self.without("io/tls13/1"), "io/tls13/2": ["a"]}, shows=["1 cases did not run: ['io/tls13/1']", "1 cases are not in the manifest: ['io/tls13/2']"])

    def test_both_do_not_resume(self):
        first, last = self.GOOD["swap/resumed"][:4], self.GOOD["swap/resumed"][4:]
        self.oracle(False, self.changed("swap/resumed", *first, *last[:2], first[2]), shows=["aws-lc: swap/resumed has to end with", "zig: swap/resumed has to end with"])
        self.oracle(False, self.changed("swap/resumed", *first[:3], "again, with a session: false", *last), shows=["not 'again, with a session: false'"])
        self.oracle(False, self.changed("swap/resumed", *first), shows=["has to end with 'client peer=server-one verdict=0 resumed=1'"])

    def test_both_get_no_session(self):
        lines = self.GOOD["swap/resumed"]
        self.oracle(False, self.changed("swap/resumed", *lines[:2], "nothing to resume", *lines), shows=["swap/resumed got no session from a good connection"])
        self.oracle(True, self.changed("swap/resumed", "server handshake -1", "nothing to resume", *lines[3:]))

    def test_both_do_not_update_keys(self):
        self.oracle(False, self.changed("io/rekey/a", "1 rekey 0 -> 1 pending=0", "2 peer rekeys 1 -> 0 SSL X"), shows=["zig: io/rekey/a did not update its keys"])
        self.oracle(False, self.changed("io/rekey/a", "1 rekey 0 -> -1 SSL X pending=0"), shows=["io/rekey/a did not update its keys"])
        self.oracle(False, self.changed("io/rekey/a", "a"), shows=["no case of io/rekey/ updated any keys"])

    def test_one_random_case_may_do_without_an_update(self):
        cases = {"io/rekey/a": ["a"]}
        self.oracle(True, cases, None, "--only", "rekey/a")
        self.oracle(False, cases, None, "--only", "rekey/", shows=["no case of io/rekey/ updated any keys"])

    def test_difference(self):
        self.oracle(False, self.GOOD, self.changed("io/tls12/0", "b"), shows=["zig: io/tls12/0 differs"])

    def test_manifest_names_what_it_expects(self):
        ends = [{"cases": ["swap/other"], "lines": ["a"]}]
        self.oracle(False, self.GOOD, manifest={**self.MANIFEST, "ends": ends}, shows=["the manifest has an end for swap/other"])


class Interop(Case):
    def interop(self, good, body, shows=()):
        with open(os.path.join(HERE, "interop.py")) as f:
            text = f.read()
        self.assertIn("\nmake_certificates()\n", text)
        self.write("interop.py", text.replace("\nmake_certificates()\n", f"\n@over([()])\ndef planted():\n    {body}\n\n\nmake_certificates()\n"))
        self.run_script(good, sys.executable, "-I", self.path("interop.py"), "peer", "gopeer", "out", "--only", "planted", shows=shows)

    def test_good(self):
        self.interop(True, "pass", ["1 cases: 1 pass, 0 fail"])

    def test_empty_message(self):
        self.interop(False, "raise AssertionError", ["FAILED planted", "0 pass, 1 fail"])

    def test_refusals(self):
        """A case that expects a refusal takes neither another failure nor another stage for it."""
        line = "failed stage=handshake reason=A verify=20\\n"
        self.interop(True, f"refused('{line}', 'handshake', 'A', 20, 3)")
        self.interop(True, f"refused('version=1\\n{line}'.replace('handshake', 'data'), 'data', 'A', 20, 4)")
        for body in (f"refused('{line}', 'handshake', 'B', 20, 3)", f"refused('{line}', 'data', 'A', 20, 4)",
                     f"refused('{line}', 'handshake', 'A', 62, 3)", f"refused('{line}', 'handshake', 'A', 20, 1)",
                     f"refused('{line}'.replace('handshake', 'connect'), 'handshake', 'A', 20, 3)",
                     f"refused('version=1\\n{line}', 'handshake', 'A', 20, 3)", f"refused('{line}' * 2, 'handshake', 'A', 20, 3)",
                     "refused('', 'handshake', 'A', 20, 3)"):
            self.interop(False, body, ["expected a refusal with"])

    def test_openssl_status(self):
        """OpenSSL's client can show everything that a case looks for and still fail."""
        self.write("peer", "#!/bin/sh\necho listening on 1; exec sleep 60\n", 0o755)
        for status, total in (0, "2 pass, 0 fail"), (1, "0 pass, 2 fail"):
            self.write("openssl", f"""\
                #!/bin/sh
                [ "$1" = s_client ] || exit 0
                printf 'zzz\\nNew, TLS\\nReused, TLS\\n'
                exit {status}
                """, 0o755)
            self.run_script(status == 0, sys.executable, "-I", os.path.join(HERE, "interop.py"), "peer", "gopeer", "out", "--openssl", self.path("openssl"),
                            "--only", "resumption-openssl-client", shows=[total])

    def test_crashes(self):
        self.interop(True, "client(['sh', '-c', 'exit 1'])")
        self.interop(False, "client(['sh', '-c', 'kill -ABRT $$'])", ["the client crashed with -6"])
        for end, status in ("exec sleep 60", None), ("kill -ABRT $$", -6), ("kill $$", -15), ("exit 0", 0), ("echo thread 1 panic: oh; exec sleep 60", -15):
            self.interop(status is None, f"with Server(['sh', '-c', 'echo on 1; {end}'], rb'on (1)'): time.sleep(1)",
                         [] if status is None else [f"the server ended with {status}:"])


@unittest.skipUnless(sys.argv[1:], "needs a shim")
class Quic(Case):
    """What the shim makes of a peer that ends or breaks the stream."""

    def shim(self, answer, reset=False, crash=None):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            command = [SHIM, "-port", str(listener.getsockname()[1]), "-shim-id", "1", "-quic", "-quic-transport-params", "AQI=", "-advertise-alpn", "\x03foo"]
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.addCleanup(process.wait)
            self.addCleanup(process.kill)
            listener.settimeout(20)
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(20)
                # The number of the shim, then the record of its first flight.
                stream = peer.makefile("rb")
                length = struct.unpack(">I", stream.read(16)[12:])[0]
                stream.read(length)
                if crash:
                    process.send_signal(crash)
                peer.sendall(answer)
                if reset:
                    peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                else:
                    peer.shutdown(socket.SHUT_WR)
                    try:
                        stream.read()
                    except ConnectionResetError:
                        pass  # it left without reading the answer
                stream.close()
            text = process.communicate(timeout=20)[0]
        return process.returncode, text

    def test_end(self):
        code, text = self.shim(b"")
        self.assertIn("the stream ended during the handshake", text)
        self.assertEqual(code, 1)

    def test_transport_error(self):
        code, text = self.shim(b"", reset=True)
        self.assertIn("the QUIC transport failed", text)
        self.assertEqual(code, 1)

    def test_crash(self):
        for number in (signal.SIGABRT, signal.SIGSEGV):
            self.assertEqual(self.shim(b"", crash=number)[0], 90)

    def test_record_errors(self):
        header = struct.Struct(">BBHI")
        for answer in (b"\x16\0\0", header.pack(22, 0, 0, 9) + b"short", header.pack(22, 0, 0x1301, 1) + b"x",
                       header.pack(22, 9, 0, 1) + b"x", header.pack(22, 2, 0, 1) + b"x"):
            code, text = self.shim(answer)
            self.assertIn("a QUIC record is cut off", text)
            self.assertEqual(code, 90, text)


if __name__ == "__main__":
    if sys.argv[1:]:
        SHIM = os.path.abspath(sys.argv[1])
    unittest.main(argv=sys.argv[:1], verbosity=1)
