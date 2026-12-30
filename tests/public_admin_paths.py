"""Check who answers /admin/* on the public listener, with and without an isolated admin listener.

Usage: public_admin_paths.py SLUICE_SERVER [--http2] [--http3]. Uses only Python's standard library, and curl for HTTP/2.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time

TOKEN = "operator-secret"
BEARER = f"Authorization: Bearer {TOKEN}"
HOST = "app.example.test"
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
# Every spelling that could be mistaken for an operator path by one parser and not by another.
TRICKS = (
    "/admin/", "/admin/drain", "/admin/drain?now=1", "/admin/health", "/admin/routes", "/admin/routes?x",
    "/admin/sni", "/admin/activate", "/admin/handover", "/admin/spans", "/admin//drain", "//admin/drain",
    "/admin/../admin/drain", "/x/../admin/drain", "/admin/./drain", "/admin%2fdrain", "/admin%2Fdrain",
    "/%61dmin/drain", "/Admin/drain", "/ADMIN/DRAIN", "/admin/%64rain",
)
TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS.check_hostname = False
TLS.verify_mode = ssl.CERT_NONE  # isolated fixture uses a new ephemeral certificate


def read_head(stream):
    lines = []
    while (line := stream.readline()) not in (b"\r\n", b""):
        lines.append(line.decode("latin-1").rstrip("\r\n"))
    return lines


@contextmanager
def app(name):
    """An origin that reports the request it received, and echoes bytes after an upgrade."""
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            while lines := read_head(self.rfile):
                fields = {k.lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
                method, target, _ = lines[0].split(" ")
                self.rfile.read(int(fields.get("content-length", 0)))
                if fields.get("upgrade", "").lower() == "websocket":
                    self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                                     b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
                    self.wfile.write(self.rfile.read(4))
                    return
                body = f"{name} {method} {target}".encode()
                if "authorization" in fields:
                    body += f" [{fields['authorization']}]".encode()
                self.wfile.write(b"HTTP/1.1 200 OK\r\nX-App: %s\r\nContent-Length: %d\r\n\r\n" % (name.encode(), len(body)))
                if method != "HEAD":
                    self.wfile.write(body)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with Server(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()


def exchange(sock, method, target, fields=(), body=b""):
    """Send the target exactly as given and return status, fields and body."""
    head = [f"{method} {target} HTTP/1.1", f"Host: {HOST}", "Connection: close", *fields]
    if body or method in ("POST", "PUT", "PATCH"):
        head.append(f"Content-Length: {len(body)}")
    sock.sendall("\r\n".join([*head, "", ""]).encode() + body)
    with sock.makefile("rb") as stream:
        lines = read_head(stream)
        got = {k.lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
        length = 0 if method == "HEAD" else int(got.get("content-length", 0))
        return int(lines[0].split(" ")[1]), got, stream.read(length)


class Server:
    def __init__(self, binary, directory, name, args, inherited=False):
        self.binary, self.port, self.admin = binary, None, None
        token = directory / f"{name}.token"
        token.write_text(TOKEN)
        token.chmod(0o600)
        self.log = open(directory / f"{name}.log", "w+")
        command = [binary, "--admin-token-file", str(token), *args]
        if inherited:
            listeners = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
            self.port, self.admin = (s.getsockname()[1] for s in listeners)
            # LISTEN_PID must name the process that adopts the descriptors 3 and 4.
            launch = ("import os,sys; a,b=map(int,sys.argv[1:3]); a,b=os.dup(a),os.dup(b)\n"
                      "while min(a,b)<5: a,b=os.dup(a),os.dup(b)\n"
                      "os.dup2(a,3); os.dup2(b,4); os.environ.update(LISTEN_PID=str(os.getpid()),LISTEN_FDS='2',"
                      "LISTEN_FDNAMES='https:admin'); os.execv(sys.argv[3], sys.argv[3:])")
            fds = [s.fileno() for s in listeners]
            self.proc = subprocess.Popen([sys.executable, "-c", launch, *map(str, fds), *command], pass_fds=fds, stderr=self.log)
            for s in listeners:
                s.close()
        else:
            with socket.create_server(("127.0.0.1", 0)) as s:
                self.port = s.getsockname()[1]
            self.proc = subprocess.Popen([*command, "--port", str(self.port)], stderr=self.log)

    def __enter__(self):
        for _ in range(200):
            if self.proc.poll() is not None:
                self.log.seek(0)
                raise RuntimeError(f"server exited with {self.proc.returncode}: {self.log.read()}")
            try:
                if self.public("GET", "/readyz")[0] == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.05)
        self.__exit__()
        raise RuntimeError("server did not become ready")

    def __exit__(self, *_):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()

    def connect(self):
        return TLS.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=5), server_hostname=HOST)

    def public(self, method, target, fields=(), body=b""):
        with self.connect() as sock:
            return exchange(sock, method, target, fields, body)

    def operator(self, method, target, fields=(BEARER,), body=b""):
        if isinstance(self.admin, int):
            sock = socket.create_connection(("127.0.0.1", self.admin), timeout=5)
        else:
            sock = socket.socket(socket.AF_UNIX)
            sock.settimeout(5)
            sock.connect(self.admin)
        with sock:
            return exchange(sock, method, target, fields, body)

    def http2(self, method, target, fields=()):
        command = ["curl", "--http2", "-ksS", "--max-time", "5", "--request-target", target, "-w", "\n%{http_version} %{http_code}",
                   "-H", f"Host: {HOST}", *(["-I"] if method == "HEAD" else ["-X", method])]
        for field in fields:
            command += ["-H", field]
        body, status = subprocess.check_output([*command, f"https://127.0.0.1:{self.port}/"]).rsplit(b"\n", 1)
        assert status.startswith(b"2 "), status
        return int(status[2:]), {}, body

    def http3(self, target):
        probe = subprocess.check_output([self.binary, "--h3-probe", str(self.port), target], stderr=subprocess.STDOUT, timeout=8)
        return int(probe.splitlines()[0].removeprefix(b"HTTP/3 "))

    def websocket(self, target):
        """Return the upgrade status and the bytes echoed through the tunnel."""
        with self.connect() as sock:
            sock.sendall((f"GET {target} HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            with sock.makefile("rb") as stream:
                status = int(read_head(stream)[0].split(" ")[1])
                if status != 101:
                    return status, b""
                sock.sendall(b"ping")
                return status, stream.read(4)


def table(directory, name, *routes):
    path = directory / f"{name}.json"
    path.write_text(json.dumps({"routes": [dict(host=HOST, upstream_host="127.0.0.1", allow_websocket=True, **r) for r in routes]}))
    return path


def expect(label, got, want):
    assert got == want, f"{label}: got {got!r}, want {want!r}"


def check_builtins(server):
    """These paths never depend on where the operator API listens."""
    expect("healthz", server.public("GET", "/healthz")[0], 200)
    status, fields, _ = server.public("GET", "/.well-known/acme-challenge/token")
    assert status == 404 and "x-app" not in fields, "ACME challenges must stay with Sluice"
    expect("metrics without a token", server.public("GET", "/metrics")[0], 401)
    expect("metrics with a token", server.public("GET", "/metrics", [BEARER])[0], 200)


def check_public_h1(server, name="app"):
    for method in METHODS:
        status, fields, body = server.public(method, "/admin/login", body=b"form" if method == "POST" else b"")
        expect(f"HTTP/1.1 {method}", (status, fields.get("x-app")), (200, name))
        expect(f"HTTP/1.1 {method} body", body, b"" if method == "HEAD" else f"{name} {method} /admin/login".encode())
    for scheme in ("https", "HTTPS"):
        expect(f"absolute-form {scheme}", server.public("POST", f"{scheme}://{HOST}/admin/drain")[2],
               f"{name} POST /admin/drain".encode())
    expect("WebSocket", server.websocket("/admin/live"), (101, b"ping"))
    # The application's own credentials reach it unchanged; every spelling of the operator's is refused.
    for value in ("Bearer app-token", "Basic dXNlcjpwYXNz", f"Bearer {TOKEN}x"):
        expect(f"application credential {value}", server.public("GET", "/admin/login", [f"Authorization: {value}"])[2],
               f"{name} GET /admin/login [{value}]".encode())
    for value in (f"Bearer\t{TOKEN}", f"Bearer \t{TOKEN}", f"bearer  {TOKEN}"):
        status, _, body = server.public("GET", "/admin/login", [f"Authorization: {value}"])
        expect(f"operator credential {value!r}", (status, body), (403, b""))


def check_tricks(request, protocol, name="app"):
    for target in TRICKS:
        for method in ("GET", "POST"):
            label = f"{protocol} {method} {target}"
            expect(label, request(method, target)[2], f"{name} {method} {target}".encode())
            # An operator credential is refused: neither executed here nor given to the application.
            status, _, body = request(method, target, [BEARER])
            expect(label + " with the operator token", (status, body), (403, b""))


def check_isolated(server, http2):
    generation = server.operator("GET", "/admin/routes")[1]["etag"]
    check_public_h1(server)
    check_tricks(server.public, "HTTP/1.1")
    if http2:
        for method in METHODS:
            status, _, body = server.http2(method, "/admin/login")
            expect(f"HTTP/2 {method}", status, 200)
            assert (b"x-app: app" if method == "HEAD" else f"app {method} /admin/login".encode()) in body, body
        check_tricks(server.http2, "HTTP/2")
    check_builtins(server)
    # Nothing above drained the server or changed its routes.
    expect("operator health", server.operator("GET", "/admin/health")[0], 200)
    expect("route generation", server.operator("GET", "/admin/routes")[1]["etag"], generation)
    # The operator listener has no route to the application.
    for target in ("/admin/login", "/login", "/", "//admin/login", f"https://{HOST}/admin/login"):
        status, fields, body = server.operator("GET", target)
        assert status == 404 and "x-app" not in fields and not body.startswith(b"app "), (target, status, body)


def run_unix(binary, directory, port, other, http2):
    routes = table(directory, "unix", dict(upstream_port=port))
    socket_path = str(directory / "admin.sock")
    with Server(binary, directory, "unix", ["--routes-file", str(routes), "--admin-unix", socket_path]) as server:
        server.admin = socket_path
        check_isolated(server, http2)
        # A table may send one operator-looking subtree of the application elsewhere.
        for prefix, status in (("/admin/", 200), ("/admin/reports", 200), ("/.well-known/acme-challenge/x", 400)):
            document = table(directory, "candidate", dict(upstream_port=port), dict(upstream_port=other, path_prefix=prefix)).read_bytes()
            expect(f"validate {prefix}", server.operator("POST", "/admin/routes/validate", body=document)[0], status)


def run_cors(binary, directory, port):
    """A preflight is answered here, unless it carries the operator token."""
    routes = table(directory, "cors", dict(upstream_port=port))
    origin = "https://ui.example.test"
    with Server(binary, directory, "cors", ["--routes-file", str(routes), "--admin-unix", str(directory / "cors.sock"),
                                            "--cors-origin", origin]) as server:
        preflight = [f"Origin: {origin}", "Access-Control-Request-Method: POST"]
        expect("preflight", server.public("OPTIONS", "/admin/login", preflight)[0], 204)
        status, fields, _ = server.public("OPTIONS", "/admin/login", [*preflight, BEARER])
        expect("preflight with the operator token", (status, fields.get("x-app")), (403, None))


def run_inherited(binary, directory, port, other):
    routes = table(directory, "inherited", dict(upstream_port=port), dict(upstream_port=other, path_prefix="/admin/reports"))
    with Server(binary, directory, "inherited", ["--routes-file", str(routes)], inherited=True) as server:
        expect("inherited listener", server.public("GET", "/admin/login")[2], b"app GET /admin/login")
        expect("own prefix", server.public("GET", "/admin/reports/1")[2], b"other GET /admin/reports/1")
        expect("operator health", server.operator("GET", "/admin/health")[0], 200)


def run_listen(binary, directory, port, http2, http3):
    """A legacy proxy table, and no table at all."""
    with socket.create_server(("127.0.0.1", 0)) as s:
        admin = s.getsockname()[1]
    listen = ["--admin-listen", f"127.0.0.1:{admin}"]
    with Server(binary, directory, "legacy", ["--upstream", f"127.0.0.1:{port}", *listen, *(["--h3-max", "4"] if http3 else [])]) as server:
        server.admin = admin
        check_public_h1(server)
        check_tricks(server.public, "HTTP/1.1 legacy")
        check_builtins(server)
        if http2:
            expect("HTTP/2 legacy", server.http2("GET", "/admin/login")[2], b"app GET /admin/login")
        if http3:
            # HTTP/3 has no reverse proxy: a path under /admin/ gets the answer every other application path gets.
            expect("HTTP/3", [server.http3(p) for p in ("/healthz", "/login", "/admin/login", "/admin/health")], [200, 404, 404, 404])
        expect("operator health", server.operator("GET", "/admin/health")[0], 200)
    with Server(binary, directory, "none", listen) as server:
        for target in TRICKS:
            for fields in ([], [BEARER]):
                expect(f"no table {target}", server.public("GET", target, fields)[0], 404)
                assert server.public("POST", target, fields)[0] in (404, 405), target
        expect("still serving", server.public("GET", "/readyz")[0], 200)


def run_shared(binary, directory, port, http2):
    """Without an isolated listener, Sluice keeps /admin/* on the public one."""
    routes = table(directory, "shared", dict(upstream_port=port))
    requests = [lambda s: s.public] + ([lambda s: s.http2] if http2 else [])
    for name, args in (("shared", ["--routes-file", str(routes)]), ("shared-legacy", ["--upstream", f"127.0.0.1:{port}"])):
        with Server(binary, directory, name, args) as server:
            for request in (pick(server) for pick in requests):
                expect("shared without a token", request("GET", "/admin/login")[0], 401)
                status, _, body = request("GET", "/admin/login", [BEARER])
                assert status == 404 and not body.startswith(b"app "), (status, body)
                expect("shared health", request("GET", "/admin/health", [BEARER])[0], 200)
                expect("bare /admin", request("GET", "/admin")[2], b"app GET /admin")
            expect("shared WebSocket", server.websocket("/admin/live")[0], 401)
            check_builtins(server)
            if name == "shared":
                document = table(directory, "refused", dict(upstream_port=port, path_prefix="/admin/reports")).read_bytes()
                status, _, detail = server.public("POST", "/admin/routes/validate", [BEARER], document)
                expect("shared prefix", (status, json.loads(detail)["error"]), (400, "reserved_builtin_path_prefix"))
    refused = subprocess.run([binary, "--port", "0", "--routes-file", str(directory / "refused.json"), "--admin-token-file",
                              str(directory / "shared.token")], capture_output=True, text=True, timeout=10)
    assert refused.returncode != 0 and "reserved_builtin_path_prefix" in refused.stderr, refused


def run(binary, http2, http3):
    with app("app") as port, app("other") as other, TemporaryDirectory() as name, ThreadPoolExecutor() as pool:
        directory = Path(name)
        jobs = {
            "admin-unix": pool.submit(run_unix, binary, directory, port, other, http2),
            "CORS": pool.submit(run_cors, binary, directory, port),
            "inherited admin fd": pool.submit(run_inherited, binary, directory, port, other),
            "admin-listen": pool.submit(run_listen, binary, directory, port, http2, http3),
            "no isolated listener": pool.submit(run_shared, binary, directory, port, http2),
        }
        failures = {name: job.exception() for name, job in jobs.items() if job.exception()}
    for name, error in failures.items():
        print(f"FAIL {name}: {type(error).__name__}: {error}")
    if failures:
        raise SystemExit(1)
    print("Public /admin/* ownership passed with and without an isolated admin listener.")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()), http2="--http2" in sys.argv[2:], http3="--http3" in sys.argv[2:])
