"""Fetch files between QUIC implementations on loopback and compare them.

usage: interop.py NAME=PATH...

Every PATH is a quic-interop program, for example one for each -Dquic-backend.
Each of them talks to each other one in both roles, and to aioquic, which must
be installed, in both roles. Exits with 1 if anything fails.
"""
import asyncio
from pathlib import Path
import random
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, StreamDataReceived

FILES = {"large": 5_000_000, "medium": 300_000, **{f"small{i}": 700 for i in range(300)}}
SMALL = [name for name in FILES if name.startswith("small")]


class Server(QuicConnectionProtocol):
    """Serves the test files over HTTP/3 and hq-interop."""
    root = None

    def __init__(self, *arguments, **options):
        super().__init__(*arguments, **options)
        self.http, self.lines = None, {}

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol == "h3":
            self.http = H3Connection(self._quic)
        if self.http is None:
            if isinstance(event, StreamDataReceived):
                line = self.lines.pop(event.stream_id, b"") + event.data
                if event.end_stream:
                    self._quic.send_stream_data(event.stream_id, self.read(line.split()[1]), True)
                else:
                    self.lines[event.stream_id] = line
        else:
            for http_event in self.http.handle_event(event):
                if isinstance(http_event, HeadersReceived):
                    path = dict(http_event.headers)[b":path"]
                    self.http.send_headers(http_event.stream_id, [(b":status", b"200")])
                    self.http.send_data(http_event.stream_id, self.read(path), True)
        self.transmit()

    def read(self, path):
        name = path.decode().removeprefix("/")
        return (self.root / name).read_bytes() if name in FILES else b""


class Client(QuicConnectionProtocol):
    def __init__(self, *arguments, **options):
        super().__init__(*arguments, **options)
        self.http, self.bodies, self.waiting, self.done = None, {}, 0, asyncio.Event()

    async def fetch(self, names, h3):
        self.http = H3Connection(self._quic) if h3 else None
        streams = {}
        self.waiting = len(names)
        for name in names:
            stream = self._quic.get_next_available_stream_id()
            streams[stream], self.bodies[stream] = name, []
            if h3:
                self.http.send_headers(stream, [(b":method", b"GET"), (b":scheme", b"https"),
                                                (b":authority", b"localhost"), (b":path", b"/" + name.encode())], True)
            else:
                self._quic.send_stream_data(stream, f"GET /{name}\r\n".encode(), True)
        self.transmit()
        await asyncio.wait_for(self.done.wait(), 60)
        return {streams[stream]: b"".join(body) for stream, body in self.bodies.items()}

    def quic_event_received(self, event):
        if self.http is not None:
            data = [(e.stream_id, e.data, e.stream_ended) for e in self.http.handle_event(event) if isinstance(e, DataReceived)]
        elif isinstance(event, StreamDataReceived):
            data = [(event.stream_id, event.data, event.end_stream)]
        else:
            data = []
        for stream, part, end in data:
            self.bodies[stream].append(part)
            self.waiting -= end
        if self.bodies and self.waiting == 0:
            self.done.set()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def fetch(program, port, names, flags, directory):
    """Runs a quic-interop client and returns what is wrong, or None."""
    with TemporaryDirectory(dir=directory) as downloads:
        client = await asyncio.create_subprocess_exec(
            program, "client", "--timeout", "60", "--downloads", downloads, *flags,
            *(f"https://127.0.0.1:{port}/{name}" for name in names),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        _, errors = await client.communicate()
        if client.returncode:
            return errors.decode().strip()
        wrong = [name for name in names if (Path(downloads) / name).read_bytes() != (directory / "www" / name).read_bytes()]
        return f"wrong contents: {wrong[:5]}" if wrong else None


async def fetch_with_aioquic(port, names, h3, directory):
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3" if h3 else "hq-interop"], verify_mode=ssl.CERT_NONE)
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Client) as client:
        bodies = await client.fetch(names, h3)
    wrong = [name for name in names if bodies[name] != (directory / "www" / name).read_bytes()]
    return f"wrong contents: {wrong[:5]}" if wrong else None


CASES = [
    ("two files", ["large", "medium"], []),
    ("two files over HTTP/3", ["large", "medium"], ["--h3"]),
    ("300 files", SMALL, []),
    ("300 files over HTTP/3", SMALL, ["--h3"]),
    ("ChaCha20", ["medium"], ["--chacha20"]),
    ("key update", ["large"], ["--key-update"]),
    ("30 connections", SMALL[:30], ["--connection-per-request"]),
]


async def main():
    programs = dict(argument.split("=", 1) for argument in sys.argv[1:])
    if not programs:
        sys.exit(__doc__)
    passed, failed = 0, 0

    async def check(label, work):
        nonlocal passed, failed
        started = time.monotonic()
        try:
            problem = await work
        except Exception as error:
            problem = repr(error)
        passed, failed = passed + (problem is None), failed + (problem is not None)
        print(f"{'ok' if problem is None else 'FAILED'}  {label}  {time.monotonic() - started:.2f} s  {problem or ''}", flush=True)

    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        (directory / "www").mkdir()
        for name, size in FILES.items():
            (directory / "www" / name).write_bytes(random.randbytes(size))
        cert, key = directory / "cert.pem", directory / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost"], check=True, stderr=subprocess.DEVNULL)

        for server_name, server in programs.items():
            for flags in ([], ["--retry"]):
                port = free_port()
                process = subprocess.Popen([server, "server", "--loopback", "--port", str(port), "--cert", cert, "--key", key,
                                            "--www", directory / "www", *flags], stderr=subprocess.PIPE, text=True)
                try:
                    if not process.stderr.readline().startswith("serving"):
                        sys.exit(f"{server_name} does not start")
                    where = server_name + (" with Retry" if flags else "")
                    for client_name, client in programs.items():
                        for case, names, client_flags in CASES[:1] if flags else CASES:
                            await check(f"{client_name} to {where}: {case}", fetch(client, port, names, client_flags, directory))
                    for h3 in (False, True):
                        await check(f"aioquic to {where}: large and small files{' over HTTP/3' if h3 else ''}",
                                    fetch_with_aioquic(port, ["large", *SMALL[:50]], h3, directory))
                    if process.poll() is not None:
                        failed += 1
                        print(f"FAILED  {server_name} exited with {process.returncode}")
                finally:
                    process.kill()
                    process.communicate()

        Server.root = directory / "www"
        config = QuicConfiguration(is_client=False, alpn_protocols=["h3", "hq-interop"])
        config.load_cert_chain(cert, key)
        for retry in (False, True):
            port = free_port()
            server = await serve("127.0.0.1", port, configuration=config, create_protocol=Server, retry=retry)
            for client_name, client in programs.items():
                for case, names, client_flags in CASES[:1] if retry else CASES:
                    await check(f"{client_name} to aioquic{' with Retry' if retry else ''}: {case}", fetch(client, port, names, client_flags, directory))
            server.close()
    print(f"{passed} passed, {failed} failed")
    sys.exit(failed > 0)


asyncio.run(main())
