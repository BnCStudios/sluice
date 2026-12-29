#!/usr/bin/env python3
"""Connects zig-tls-peer with OpenSSL's command line tools and with Go.

usage: interop.py <zig-tls-peer> <gopeer> <out dir> [--openssl PATH] [--jobs J] [--shard I/N] [--only TEXT]

gopeer is built from gopeer/main.go with Go 1.27:
  zig build zig-tls-harness -Dprofile=tls -Dtls-backend=zig -Doptimize=ReleaseSafe
  go build -o gopeer packages/tls/zig_tls/harness/gopeer/main.go
  python3 packages/tls/zig_tls/harness/interop.py zig-out/bin/zig-tls-peer gopeer out
Prints every failure and the totals; exits 1 if anything failed or no case
ran. The work dir gets throwaway certificates. Needs OpenSSL 3.
"""
import argparse
import concurrent.futures
import os
import re
import signal
import subprocess
import sys
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("peer")
parser.add_argument("gopeer")
parser.add_argument("out")
parser.add_argument("--openssl", default="openssl")
parser.add_argument("--jobs", type=int, default=6)
parser.add_argument("--shard", default="0/1")
parser.add_argument("--only", default="")
parser.add_argument("--no-rsa-key", action="store_true", help="the peer is built with -Dcrypto-backend=zig: it must refuse RSA keys of its own")
options = parser.parse_args()
peer, gopeer, out = map(os.path.abspath, (options.peer, options.gopeer, options.out))
os.makedirs(out, exist_ok=True)
openssl = options.openssl
# How Zig begins to report one.
CRASH = re.compile(r"panic: |^(Segmentation fault|Illegal instruction|Bus error|Arithmetic exception|General protection)", re.M)

SUITES = {
    13: {name: name for name in ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")},
    12: {
        "ECDHE-RSA-AES128-GCM-SHA256": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-RSA-AES256-GCM-SHA384": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "ECDHE-RSA-CHACHA20-POLY1305": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    },
}
GROUPS = ("X25519", "P-256", "P-384")
SIZE = 100000


def file(name):
    return os.path.join(out, name)


def make_certificates():
    def run(*command):
        subprocess.run([openssl, *command], check=True, capture_output=True, cwd=out)

    for ca in ("ca", "other-ca"):
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", ca + ".key",
            "-out", ca + ".pem", "-days", "2", "-subj", "/CN=" + ca)
    keys = {
        "rsa": ["rsa:2048"], "ecdsa": ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
        "p384": ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"], "ed25519": ["ed25519"], "client": ["rsa:2048"],
    }
    for name, kind in keys.items():
        with open(file(name + ".ext"), "w") as f:
            f.write("subjectAltName=DNS:localhost\nkeyUsage=digitalSignature\nbasicConstraints=CA:FALSE\n")
        run("req", "-newkey", *kind, "-nodes", "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=localhost")
        run("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-out", name + ".pem", "-days", "2",
            "-extfile", name + ".ext")


class Server:
    """A server process, its port and everything it printed."""

    def __init__(self, command, pattern):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=out)
        self.output = b""
        self.port = None
        ready = threading.Event()

        def read():
            while chunk := self.process.stdout.read1(65536):
                self.output += chunk
                if self.port is None and (match := re.search(pattern, self.output)):
                    self.port = match[1].decode()
                    ready.set()
            ready.set()

        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()
        ready.wait(20)
        if self.port is None:
            raise AssertionError("the server did not start: " + self.output.decode(errors="replace"))

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        # A server goes on until it is stopped here, so any other end is a
        # crash. One that still writes its trace has at least begun with it.
        time.sleep(0.1)
        early = self.process.poll() is not None
        self.process.terminate()
        try:
            ended = self.process.wait(20)
        finally:
            self.process.kill()
        self.reader.join(5)
        text = self.output.decode(errors="replace")
        if kind is None and (early or ended != -signal.SIGTERM or CRASH.search(text)):
            raise AssertionError(f"the server ended with {ended}: {text}")


def our_server(*flags):
    return Server([peer, "server", *flags], rb"listening on (\d+)\n")


def go_server(version, *flags):
    return Server([gopeer, "server", "-version", str(version), "-ca", "ca.pem", *flags], rb"listening on (\d+)\n")


def openssl_server(version, *flags):
    return Server([openssl, "s_server", "-accept", "127.0.0.1:0", "-www", f"-tls1_{version - 10}", *flags], rb"ACCEPT [^\n]*:(\d+)\n")


def client(command, lines=None, until=None):
    """Runs a client. With `lines` it gets them one by one, as if typed, and
    its input ends once `until` shows in the output (or after a while)."""
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=out)
    output = []
    reader = threading.Thread(target=lambda: output.extend(iter(lambda: process.stdout.read1(65536), b"")), daemon=True)
    reader.start()
    try:
        for line in lines or []:
            time.sleep(0.4)
            process.stdin.write(line)
            process.stdin.flush()
        deadline = time.monotonic() + 15
        while until and process.poll() is None and time.monotonic() < deadline and not until(b"".join(output)):
            time.sleep(0.05)
        process.stdin.close()
    except BrokenPipeError:
        pass  # its output says why it gave up
    try:
        code = process.wait(60)
    finally:
        process.kill()
    reader.join(5)
    text = b"".join(output).decode(errors="replace")
    # Some cases expect a failure, which a crash is not.
    expect(0 <= code < 128, f"the client crashed with {code}", text)
    return code, text


def seen(server, text, count=1):
    """Waits until the server has printed `text`."""
    for _ in range(100):
        if server.output.count(text.encode()) >= count:
            return True
        time.sleep(0.05)
    return False


def expect(condition, *shown):
    if not condition:
        raise AssertionError("\n".join(str(s) for s in shown)[-3000:])


# What zig-tls-peer's client ends with when a connection fails there.
STAGES = {"setup": 1, "connect": 2, "handshake": 3, "data": 4, "check": 5}


NOT_CHECKED = 65
NO_ISSUER = 20
OTHER_NAME = 62


def refused(shown, stage, reason, verify=NOT_CHECKED, code=None):
    """Whether zig-tls-peer reports just this failure and no connection before
    it. `verify` is X509_V_ERR_* for the peer's certificate, and `code` is the
    exit status, if it was the client."""
    lines = re.findall(r"^failed (stage=.*)$", shown, re.M)
    late = stage == "data"
    expect(lines == [f"stage={stage} reason={reason} verify={verify}"] and code in (None, STAGES[stage])
           and shown.count("version=") == late, f"expected a refusal with {stage} {reason} {verify}", code, shown)


def server_refused(server, *what):
    expect(seen(server, "failed stage="), "the server reports no failure", server.output)
    refused(server.output.decode(errors="replace"), *what)


def our_client(server, *flags):
    return client([peer, "client", "-port", server.port, *flags])


def go_client(server, version, *flags):
    return client([gopeer, "client", "-addr", "127.0.0.1:" + server.port, "-version", str(version), "-ca", "ca.pem", *flags])


def s_client(server, version, *flags, lines=(b"GET /3 HTTP/1.0\r\n\r\n",), answer=3):
    """Its answer consists of the letter z."""
    return client([openssl, "s_client", "-connect", "127.0.0.1:" + server.port, f"-tls1_{version - 10}", "-CAfile", "ca.pem",
                   "-servername", "localhost", "-verify_hostname", "localhost", "-verify_return_error", *flags],
                  lines, lambda text: b"z" * min(answer, 3) in text and text.count(b"z") >= answer)


def cert(name):
    return ["-cert", name + ".pem", "-key", name + ".key"]


class KeyRefused(Exception):
    """The case needs what the peer rightly refuses."""


def own(name="any"):
    """A certificate and key for our side; `any` is RSA where that works."""
    if not options.no_rsa_key:
        return cert("rsa" if name == "any" else name)
    if name in ("rsa", "client"):
        code, text = client([peer, "client", "-port", "1", *cert(name)])
        refused(text, "setup", "UNKNOWN_CERTIFICATE_TYPE", 0, code)
        expect("private key refused: built with -Dcrypto-backend=zig" in text, text)
        raise KeyRefused
    return cert("ecdsa" if name == "any" else name)


def versions(version):
    return ["-min", str(version), "-max", str(version)]


def suite_flags(version, suite):
    return ["-suites" if version == 13 else "-ciphers", suite]


def openssl_suite(version, suite):
    return ["-ciphersuites" if version == 13 else "-cipher", suite]


def group_list(version, suite, group):
    """TLS 1.2 wants the curve of an ECDSA certificate in the list too."""
    return group + ":P-256" if version == 12 and "-ECDSA-" in suite and group != "P-256" else group


def certificate_for(suite):
    return "rsa" if "-RSA-" in suite else "ecdsa"


cases = []


def case(function):
    """Adds one case for each tuple of arguments the decorated generator yields."""
    for arguments in function.arguments:
        name = "-".join([function.__name__.replace("_", "-")] + [str(a) for a in arguments])
        cases.append((name, function, arguments))
    return function


def over(arguments):
    def mark(function):
        function.arguments = list(arguments)
        return case(function)
    return mark


SUITE_MATRIX = [(v, s, g) for v in (12, 13) for s in SUITES[v] for g in GROUPS]


@over(SUITE_MATRIX)
def openssl_client(version, suite, group):
    with our_server(*own(certificate_for(suite)), *versions(version), "-groups", group_list(version, suite, group)) as server:
        code, text = s_client(server, version, *openssl_suite(version, suite), "-groups", group_list(version, suite, group), lines=[b"GET /100000 HTTP/1.0\r\n\r\n"], answer=SIZE)
        expect(code == 0 and text.count("z") >= SIZE, code, text[:3000])
        expect("Verify return code: 0 (ok)" in text and f"Cipher is {suite}" in text, text[:3000])
        expect(seen(server, f"group={group} "), server.output)


@over(SUITE_MATRIX)
def openssl_server_(version, suite, group):
    with openssl_server(version, *cert(certificate_for(suite)), *openssl_suite(version, suite), "-groups", group_list(version, suite, group)) as server:
        code, text = our_client(server, "-ca", "ca.pem", "-groups", group_list(version, suite, group))
        expect(code == 0 and f"cipher={suite} group={group} " in text, code, text)


GO_GROUPS = GROUPS + ("X25519MLKEM768",)
GO_MATRIX = [(v, s, g) for v in (12, 13) for s in SUITES[v] for g in GO_GROUPS if v == 13 or g != "X25519MLKEM768"]


@over(GO_MATRIX)
def go_client_(version, suite, group):
    with our_server(*own(certificate_for(suite)), "-echo", "1", "-groups", group_list(version, suite, group), *suite_flags(version, suite)) as server:
        code, text = go_client(server, version, "-groups", group_list(version, suite, group))
        expect(seen(server, f"group={group} "), code, text, server.output)
        expect(code == 0 and f"cipher={SUITES[version][suite]} " in text, code, text)


@over(GO_MATRIX)
def go_server_(version, suite, group):
    with go_server(version, *cert(certificate_for(suite))) as server:
        code, text = our_client(server, "-ca", "ca.pem", "-groups", group_list(version, suite, group), "-echo", str(SIZE), *suite_flags(version, suite))
        expect(code == 0 and f"cipher={suite} group={group} " in text, code, text)


BOTH = [(12,), (13,)]


CURVES = ["-groups", "X25519:P-256:P-384"]


# Like libssl, our side signs with Ed25519 but does not accept it by default.
@over([(v, k) for v in (12, 13) for k in ("rsa", "ecdsa", "p384", "ed25519")])
def certificate_kinds(version, kind):
    with go_server(version, *cert(kind)) as server:
        code, text = our_client(server, "-ca", "ca.pem", "-echo", "10", *CURVES)
        if kind == "ed25519":
            refused(text, "handshake", "SSLV3_ALERT_HANDSHAKE_FAILURE", code=code)
        else:
            expect(code == 0, code, text)
    with our_server(*own(kind), "-echo", "1", *CURVES) as server:
        code, text = go_client(server, version)
        expect(code == 0, code, text)
        code, text = s_client(server, version, lines=[b"zzz\n"])
        expect(code == 0 and "Verify return code: 0 (ok)" in text, code, text)


# In TLS 1.2 the scheme names the hash only, also for the smaller curves.
@over([("ecdsa",), ("p384",)])
def ecdsa_with_sha512_only(kind):
    with our_server(*cert(kind), "-echo", "1") as server:
        code, text = s_client(server, 12, "-sigalgs", "ECDSA+SHA512", lines=[b"zzz\n"])
        expect(code == 0 and "Peer signing digest: SHA512" in text, code, text)


@over(BOTH)
def resumption_openssl_client(version):
    with our_server(*own()) as server:
        saved = f"session-{version}.pem"
        code, text = s_client(server, version, "-sess_out", saved)
        expect(code == 0 and "\nNew, TLS" in text, code, text)
        code, text = s_client(server, version, "-sess_in", saved)
        expect(code == 0 and "\nReused, TLS" in text, code, text)


@over(BOTH)
def resumption_openssl_server(version):
    with openssl_server(version, *cert("rsa")) as server:
        code, text = our_client(server, "-ca", "ca.pem", "-resume")
        expect(code == 0 and "resumed=1" in text, code, text)


@over(BOTH)
def resumption_go(version):
    with our_server(*own(), "-echo", "1") as server:
        code, text = go_client(server, version, "-resume")
        expect(code == 0 and "resumed=true" in text, code, text)
    with go_server(version, *cert("rsa")) as server:
        code, text = our_client(server, "-ca", "ca.pem", "-resume", "-echo", "1000")
        expect(code == 0 and "resumed=1" in text, code, text)


@over([(v, k) for v in (12, 13) for k in ("client", "ecdsa")] + [(12, "ed25519"), (13, "ed25519")])
def client_certificate(version, kind):
    with our_server(*own(), "-ca", "ca.pem", "-require-cert", "-echo", "1") as server:
        code, text = go_client(server, version, *cert(kind))
        if kind == "ed25519":
            expect(code != 0, code, text)
            # Go finds no scheme for its key and sends no certificate.
            server_refused(server, "handshake", "PEER_DID_NOT_RETURN_A_CERTIFICATE")
            return
        expect(code == 0, code, text)
        code, text = s_client(server, version, *cert(kind), lines=[b"zzz\n"])
        expect(code == 0 and seen(server, "peer-certificate=1", 2), code, text, server.output.decode())
    with go_server(version, *cert("rsa"), "-require-cert") as server:
        code, text = our_client(server, "-ca", "ca.pem", *own(kind), "-echo", "1000")
        expect(code == 0, code, text)
    with openssl_server(version, *cert("rsa"), "-CAfile", "ca.pem", "-Verify", "2", "-verify_return_error") as server:
        code, text = our_client(server, "-ca", "ca.pem", *own(kind))
        expect(code == 0, code, text)


@over(BOTH)
def missing_client_certificate_is_refused(version):
    with our_server(*own(), "-ca", "ca.pem", "-require-cert", "-echo", "1") as server:
        code, text = go_client(server, version)
        expect(code != 0 and f"tls: {'certificate required' if version == 13 else 'handshake failure'}\n" in text, code, text)
        server_refused(server, "handshake", "PEER_DID_NOT_RETURN_A_CERTIFICATE")
    with go_server(version, *cert("rsa"), "-require-cert") as server:
        code, text = our_client(server, "-ca", "ca.pem", "-echo", "1000")
        # In TLS 1.3 the client is done before the server looks at its answer.
        if version == 13:
            refused(text, "data", "TLSV1_ALERT_CERTIFICATE_REQUIRED", 0, code)
        else:
            refused(text, "handshake", "SSLV3_ALERT_HANDSHAKE_FAILURE", 0, code)


@over(BOTH)
def untrusted_client_certificate_is_refused(version):
    with our_server(*own(), "-ca", "other-ca.pem", "-require-cert", "-echo", "1") as server:
        code, text = go_client(server, version, *cert("client"))
        expect(code != 0 and "tls: unknown certificate authority" in text, code, text)
        server_refused(server, "handshake", "CERTIFICATE_VERIFY_FAILED", NO_ISSUER)


@over(BOTH)
def untrusted_server_is_refused(version):
    with go_server(version, *cert("rsa")) as server:
        code, text = our_client(server, "-ca", "other-ca.pem", "-echo", "10")
        refused(text, "handshake", "CERTIFICATE_VERIFY_FAILED", NO_ISSUER, code)


@over(BOTH)
def wrong_name_is_refused(version):
    with go_server(version, *cert("rsa")) as server:
        code, text = our_client(server, "-ca", "ca.pem", "-name", "other.example", "-echo", "10")
        refused(text, "handshake", "CERTIFICATE_VERIFY_FAILED", OTHER_NAME, code)


@over([()])
def hello_retry_openssl():
    with our_server(*own(), "-groups", "P-384") as server:
        code, text = s_client(server, 13, "-groups", "X25519:P-384")
        expect(code == 0 and seen(server, "hrr=1") and "zzz" in text, code, text, server.output.decode())
    with openssl_server(13, *cert("rsa"), "-groups", "P-384") as server:
        code, text = our_client(server, "-ca", "ca.pem", "-expect-hrr", "-groups", "X25519:P-384")
        expect(code == 0, code, text)


@over([()])
def hello_retry_go():
    with our_server(*own(), "-groups", "P-384", "-echo", "1") as server:
        code, text = go_client(server, 13, "-groups", "X25519:P-384")
        expect(code == 0 and seen(server, "hrr=1"), code, text, server.output.decode())
    with go_server(13, *cert("rsa"), "-groups", "P-384") as server:
        code, text = our_client(server, "-ca", "ca.pem", "-expect-hrr", "-groups", "X25519:P-384", "-echo", "1000")
        expect(code == 0, code, text)


def key_updates(text):
    """How many KeyUpdate messages OpenSSL's -msg shows as received and sent."""
    return [len(re.findall(rf"^{way} TLS 1\.3, [^\n]*, KeyUpdate", text, re.M)) for way in ("<<<", ">>>")]


@over([()])
def key_update_openssl():
    with our_server(*own(), "-key-update") as server:
        code, text = s_client(server, 13, "-msg", lines=[b"K\n"] + [b"GET /3 HTTP/1.0\r\n\r\n"] * 2 + [b"GET /100000 HTTP/1.0\r\n\r\n"], answer=SIZE)
        # Each side asks the other for an update once. The server's goes out
        # with its second answer, and the client's reply with the last request.
        expect(code == 0 and text.count("z") >= SIZE and key_updates(text) == [2, 2], code, key_updates(text), text[:3000])
    with openssl_server(13, *cert("rsa"), "-msg") as server:
        code, text = our_client(server, "-ca", "ca.pem", "-key-update")
        expect(code == 0, code, text)
        # The last message of each side; all others are there by then.
        ended = seen(server, "close_notify", 2)
        shown = server.output.decode(errors="replace")
        expect(ended and key_updates(shown) == [1, 1], key_updates(shown), shown)


@over([()])
def key_update_go():
    with our_server(*own(), "-key-update", "-echo", "1") as server:
        code, text = go_client(server, 13, "-n", "1000000")
        expect(code == 0 and "new keys: read=true write=true" in text, code, text)
    with go_server(13, *cert("rsa")) as server:
        code, text = our_client(server, "-ca", "ca.pem", "-key-update", "-echo", "1000000")
        expect(code == 0 and seen(server, "new keys: read=true write=true"), code, text, server.output)
    # Without an update the keys stay, or the checks above would mean nothing.
    with our_server(*own(), "-echo", "1") as server:
        code, text = go_client(server, 13)
        expect(code == 0 and "new keys: read=false write=false" in text, code, text)


@over(BOTH)
def protocols_go(version):
    with our_server(*own(), "-echo", "1", "-alpn", "h2,http/1.1") as server:
        code, text = go_client(server, version, "-alpn", "http/1.1")
        expect(code == 0 and "alpn=http/1.1" in text, code, text)
        code, text = go_client(server, version, "-alpn", "other")
        expect(code != 0 and "no application protocol" in text, code, text)
        expect(seen(server, "failed stage=handshake reason=NO_APPLICATION_PROTOCOL"), server.output)
    with go_server(version, *cert("rsa"), "-alpn", "h2") as server:
        code, text = our_client(server, "-ca", "ca.pem", "-alpn", "http/1.1,h2", "-echo", "10")
        expect(code == 0 and "alpn=h2" in text, code, text)


make_certificates()
shard, shards = map(int, options.shard.split("/"))
chosen = [c for i, c in enumerate(cases) if i % shards == shard and options.only in c[0]]


def run(item):
    name, function, arguments = item
    try:
        function(*arguments)
        return name, None
    except KeyRefused:
        return name, KeyRefused
    except (AssertionError, subprocess.TimeoutExpired) as error:
        return name, str(error)


failed = refusals = 0
with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
    for name, error in pool.map(run, chosen):
        if error is KeyRefused:
            refusals += 1
            print(f"REFUSED {name}")
            continue
        # An assertion can come without any text.
        if error is not None:
            failed += 1
            print(f"FAILED {name}\n{error}\n")
own_key = f", {refusals} need an RSA key of our own and are refused" if options.no_rsa_key else ""
print(f"{len(chosen)} cases: {len(chosen) - failed - refusals} pass, {failed} fail{own_key}")
sys.exit(bool(failed) or not chosen)
