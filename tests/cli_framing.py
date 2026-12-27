"""Exercise the two HTTP/1 CLI readers against independent TLS records.

With --h2 the load generator's HTTP/2 client runs too, if it is built with it.
"""
from itertools import chain, repeat
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from otlp_tls import make_ca, make_leaf


CHUNKED = (
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"2\r\nh",
    b"e\r\n3\r\nllo\r\n0\r\n",
    b"\r\n",
)
SHORT = (b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", b"short")
# Larger than the load generator's original 4 KiB read buffer. The next
# response must begin at a status line, even when several reads were needed.
FIRST = (b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n", b"x" * 5000)
CLOSE = (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",)


def fragmented_response():
    # Each sendall writes a separate TLS record. Cross the old 65,536-read
    # cutoff with a modest body, then verify a second response on this socket.
    size = 65_537
    head = f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode()
    return chain((head,), repeat(b"x", size))


def serve_connection(context, listener, responses, keep_alive_requests):
    raw, _ = listener.accept()
    with raw:
        raw.settimeout(5)
        with context.wrap_socket(raw, server_side=True) as conn:
            for index, pieces in enumerate(responses):
                request = bytearray()
                while b"\r\n\r\n" not in request:
                    data = conn.recv(4096)
                    assert data and len(request) < 8192, request
                    request.extend(data)
                assert request.startswith(b"GET "), request
                if index < keep_alive_requests:
                    assert b"connection: keep-alive" in request.lower().split(b"\r\n"), request
                deadline = monotonic() + 15
                for piece in pieces:
                    if monotonic() >= deadline:
                        raise TimeoutError("sending TLS response records")
                    conn.sendall(piece)
            # Send TLS close_notify even for the incomplete HTTP body.
            # A client reporting an error may close without replying.
            try:
                conn.unwrap().close()
            except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
                pass


def exercise(context, ca, binary, load, reuse, truncated, replace=False, first=FIRST):
    final = SHORT if truncated else CHUNKED
    responses = (first, final) if reuse else (final,)
    count = len(responses) + int(replace)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)
        args = [binary, "--port", str(listener.getsockname()[1]), "--cacert", ca, "-n", str(count)]
        if load:
            args += ["-c", "1"]
            if reuse:
                args.append("--keep-alive")
        else:
            args.append("--allow-loopback")
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            try:
                if replace:
                    serve_connection(context, listener, (CLOSE,), keep_alive_requests=1)
                # The client requests close on its last GET. The pooled load
                # worker requests keep-alive even on its last sample.
                keep_alive_requests = len(responses) if load and reuse else len(responses) - 1
                serve_connection(context, listener, responses, keep_alive_requests)
                output = proc.communicate(timeout=5)[0].decode()
            finally:
                if proc.poll() is None:
                    proc.kill()
    if load:
        assert proc.returncode == 0, (args, output)
        assert f"2xx={count - int(truncated)} " in output, (args, output)
        assert f"errors={int(truncated)}\n" in output, (args, output)
    elif truncated:
        assert proc.returncode > 0 and "HTTP/1.1 200 OK |" not in output, (args, output)
    else:
        assert proc.returncode == 0 and "HTTP/1.1 200 OK | hello" in output, (args, output)
        if replace:
            assert "HTTP/1.1 200 OK | hello (pool_hits=1 pool_misses=2)" in output, (args, output)


def h2_frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def serve_h2(context, listener, *endings):
    """Answers each request with the frames of its ending."""
    raw, _ = listener.accept()
    with raw:
        raw.settimeout(5)
        with context.wrap_socket(raw, server_side=True) as conn, conn.makefile("rb") as reader:
            assert conn.selected_alpn_protocol() == "h2"
            assert reader.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            conn.sendall(h2_frame(4, 0, 0))
            for index, ending in enumerate(endings):
                stream = 2 * index + 1
                while True:
                    head = reader.read(9)
                    assert len(head) == 9, "the client closed before request %d" % stream
                    reader.read(int.from_bytes(head[:3], "big"))
                    if head[3] == 1:
                        break
                assert int.from_bytes(head[5:], "big") == stream, head
                conn.sendall(ending(stream))
            if endings[-1] is stall:
                conn.settimeout(8)
                while conn.recv(4096):  # until the client gives up
                    pass


def ok(stream, end=True):
    return h2_frame(1, 4, stream, b"\x88") + (h2_frame(0, 1, stream) if end else b"")


def goaway(last):
    return h2_frame(7, 0, 0, last.to_bytes(4, "big") + bytes(4))


def ok_and_goaway(stream):
    return ok(stream) + goaway(stream)


def reset(stream):
    return ok(stream, end=False) + h2_frame(3, 0, stream, b"\0\0\0\2")


def cut(stream):
    return ok(stream, end=False)


def stall(stream):
    return ok(stream, end=False)


def late_goaway(stream):
    """The request crossed with the GOAWAY, so it was not processed."""
    return goaway(stream - 2 if stream > 1 else 0)


def ok_and_no_more(stream):
    """MAX_CONCURRENT_STREAMS becomes 0, so the next request cannot be sent."""
    return h2_frame(4, 0, 0, b"\0\3" + bytes(4)) + ok(stream)


def refuse(stream):
    return h2_frame(3, 0, stream, b"\0\0\0\7")


def exercise_h2(context, ca, load):
    context.set_alpn_protocols(["h2"])
    for keep_alive, connections, ok_count, errors in (
        # A response counts once it is complete, and a connection that is over
        # is replaced without losing a request.
        (True, ((ok, ok_and_goaway), (reset,), (cut,), (ok,)), 3, 2),
        # A server that stops in the middle costs one request and a few seconds.
        (True, ((stall,), (ok,)), 1, 1),
        # A request that the server did not process is sent again,
        (True, ((ok, late_goaway), (refuse,), (ok,)), 2, 0),
        (True, ((ok_and_no_more,), (ok,)), 2, 0),
        (False, ((refuse,), (ok,), (ok,)), 2, 0),
        # but not for ever.
        (True, ((late_goaway,),) * 4 + ((refuse,),) * 4 + ((ok,),), 1, 2),
        (False, ((refuse,),) * 4 + ((ok,),), 1, 1),
    ):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(10)
            count = ok_count + errors
            args = [load, "--port", str(listener.getsockname()[1]), "--cacert", ca, "--proto", "h2", "-n", str(count), "-c", "1"]
            with subprocess.Popen(args + ["-k"] * keep_alive, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
                try:
                    for endings in connections:
                        serve_h2(context, listener, *endings)
                    output = proc.communicate(timeout=5)[0].decode()
                finally:
                    if proc.poll() is None:
                        proc.kill()
        assert proc.returncode == 0 and f"2xx={ok_count} " in output and f"errors={errors}\n" in output, (connections, output)


def main(client, load, h2=None):
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        ca_key, ca = make_ca(directory, "cli")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(*make_leaf(directory, ca_key, ca, "loopback", "IP:127.0.0.1", 1))
        for binary, is_load in ((client, False), (load, True)):
            for reuse in (False, True):
                for truncated in (False, True):
                    exercise(context, ca, binary, is_load, reuse, truncated)
        # After a server-requested close, keep pooling on the replacement
        # connection. Both remaining requests must use that same socket.
        exercise(context, ca, load, load=True, reuse=True, truncated=False, replace=True)
        exercise(context, ca, client, load=False, reuse=True, truncated=False, replace=True)
        exercise(context, ca, load, load=True, reuse=True, truncated=False, first=fragmented_response())
        print("Both TLS CLIs passed all eleven HTTP/1 framing cases.")
        if h2 == "--h2":
            exercise_h2(context, ca, load)
            print("The load generator passed the HTTP/2 cases.")


if __name__ == "__main__":
    main(*sys.argv[1:])
