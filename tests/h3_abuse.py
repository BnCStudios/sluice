"""Check HTTP/3 requests, protocol errors and limits against a running server."""
import argparse
import asyncio
from dataclasses import replace
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.buffer import encode_uint_var as varint
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection, QuicConnectionId
from aioquic.quic.events import ConnectionTerminated, StopSendingReceived, StreamDataReceived, StreamReset
from aioquic.tls import Epoch
import pylsqpack

NO_ERROR, STREAM_CREATION_ERROR, CLOSED_CRITICAL_STREAM = 0x100, 0x103, 0x104
FRAME_UNEXPECTED, FRAME_ERROR, EXCESSIVE_LOAD, ID_ERROR = 0x105, 0x106, 0x107, 0x108
SETTINGS_ERROR, MISSING_SETTINGS, REQUEST_CANCELLED = 0x109, 0x10A, 0x10C
INTERNAL_ERROR = 0x102
REQUEST_INCOMPLETE, MESSAGE_ERROR = 0x10D, 0x10E
QPACK_DECOMPRESSION_FAILED, QPACK_ENCODER_STREAM_ERROR, QPACK_DECODER_STREAM_ERROR = 0x200, 0x201, 0x202

# The server gives each connection this long (H3ServerOptions.exchange_timeout_ns).
EXCHANGE_TIMEOUT = 5
CONNECTION_REFUSED = 0x02
CONNECTION_ID_LIMIT_ERROR = 0x09
NO_APPLICATION_PROTOCOL = 0x178
SETTINGS = b"\x00\x04\x00"


def frame(kind, payload=b""):
    return varint(kind) + varint(len(payload)) + payload


def literal(name, value):
    """A field line that uses neither table, with names below 2^7 + 7 octets."""
    prefix = bytes([0x20 | len(name)]) if len(name) < 7 else bytes([0x27, len(name) - 7])
    size = len(value)
    if size < 127:
        return prefix + name + bytes([size]) + value
    out, size = b"\x7f", size - 127
    while size >= 128:
        out, size = out + bytes([size % 128 | 128]), size // 128
    return prefix + name + out + bytes([size]) + value


def headers(*extra, base=((b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                          (b":path", b"/healthz"))):
    return frame(1, b"\x00\x00" + b"".join(literal(*field) for field in (*base, *extra)))


GET = headers()
GOAWAY = frame(7, b"\x04")


class Raw(QuicConnectionProtocol):
    """Writes stream octets as given and records how the server reacts."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.streams, self.resets, self.stops = {}, {}, {}
        self.closed = self.closed_at = None
        self.changed = asyncio.Event()

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            self.streams[event.stream_id] = self.streams.get(event.stream_id, b"") + event.data
        elif isinstance(event, StreamReset):
            self.resets[event.stream_id] = event.error_code
        elif isinstance(event, StopSendingReceived):
            self.stops[event.stream_id] = event.error_code
        elif isinstance(event, ConnectionTerminated):
            self.closed, self.closed_at = event.error_code, time.monotonic()
        self.changed.set()

    def write(self, stream, data, end=False):
        self._quic.send_stream_data(stream, data, end)
        self.transmit()

    async def until(self, check, timeout, context):
        deadline = time.monotonic() + timeout
        while not check():
            self.changed.clear()
            left = deadline - time.monotonic()
            assert left > 0, (context, self.closed, self.resets, self.stops, self.streams)
            try:
                await asyncio.wait_for(self.changed.wait(), left)
            except asyncio.TimeoutError:
                pass


class DynamicH3(H3Connection):
    """Offers a dynamic QPACK table, which aioquic no longer does by itself."""

    def _init_connection(self):
        self._max_table_capacity, self._blocked_streams = 4096, 16
        self._decoder = pylsqpack.Decoder(4096, 16)
        super()._init_connection()


class Http(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = DynamicH3(self._quic)
        self.fields, self.body = [], b""
        self.finished = asyncio.get_running_loop().create_future()

    def quic_event_received(self, event):
        for received in self.http.handle_event(event):
            if isinstance(received, HeadersReceived):
                self.fields += received.headers
            elif isinstance(received, DataReceived):
                self.body += received.data
            if getattr(received, "stream_ended", False) and not self.finished.done():
                self.finished.set_result(None)


async def exchange(target, method=b"GET", path=b"/healthz", body=(), trailers=None, fields=()):
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Http) as client:
        stream = client._quic.get_next_available_stream_id()
        client.http.send_headers(stream, [(b":method", method), (b":scheme", b"https"), (b":authority", b"localhost"),
                                          (b":path", path), *fields], end_stream=not body and trailers is None)
        for index, part in enumerate(body):
            client.http.send_data(stream, part, end_stream=trailers is None and index == len(body) - 1)
            client.transmit()
        if trailers is not None:
            client.http.send_headers(stream, trailers, end_stream=True)
        client.transmit()
        await asyncio.wait_for(client.finished, 4)
        settings = client.http.received_settings
        assert settings == {6: 65536} and client.http.sent_settings[1] == 4096, settings
        return dict(client.fields)[b":status"], client.body


async def raw(target, inputs, check, timeout=3):
    """Sends each (stream, octets, end) and waits for `check`. Streams count from
    zero per direction, so `c0` is the first request and `u0` a first unidirectional stream."""
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        ids = {}
        for name, data, end in inputs:
            if name not in ids:
                ids[name] = client._quic.get_next_available_stream_id(is_unidirectional=name[0] == "u")
            client.write(ids[name], data, end)
        await client.until(lambda: check(client), timeout, inputs[-1][:2])
        # Leaving this block also closes the connection, from our side.
        client.closed_by_server = client.closed
        return client


async def expect_close(target, code, *inputs):
    client = await raw(target, inputs, lambda client: client.closed is not None)
    assert client.closed_by_server == code, (inputs[-1][:2], hex(client.closed_by_server), hex(code))


def ended(client):
    """Whether the server said that the connection is over: GOAWAY after the only request, then a close."""
    return client.closed == NO_ERROR and client.streams.get(3, b"").endswith(GOAWAY)


async def expect_reset(target, code, *inputs):
    client = await raw(target, inputs, lambda client: 0 in client.resets and client.closed is not None)
    assert client.resets == {0: code} and ended(client), (inputs[-1], client.resets, client.closed, client.streams)


async def requests(target):
    reference = await exchange(target)
    assert reference[0] == b"200" and reference[1], reference
    # /healthz allows only GET. A HEAD response has no body even so.
    assert await exchange(target, b"HEAD") == (b"405", b"")
    # Fields that the server's table cannot hold, sent twice so that an encoder
    # with a dynamic table would refer to it.
    fields = [(b"x-custom-field", b"a value worth a table entry")] * 2 + [(b"cookie", b"a=b")] * 2
    assert await exchange(target, fields=fields) == reference
    # Bodies up to the stream window, with and without trailers.
    for size in (0, 1, 1000, 100_000, 200_000):
        parts = [b"p" * min(3000, size - at) for at in range(0, size, 3000)] or [b""]
        for trailers in (None, [(b"x-sum", b"1")]):
            status, _ = await exchange(target, b"POST", body=parts, trailers=trailers,
                                       fields=[(b"content-length", str(size).encode())])
            assert status == b"405", (size, status)
    # Responses are followed by GOAWAY and, a little later, a close, since a
    # connection serves one request. Until then the server is there.
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        client.write(client._quic.get_next_available_stream_id(), GET, True)
        await client.until(lambda: 0 in client.streams and client.streams.get(3, b"").endswith(GOAWAY), 3, "GOAWAY")
        await asyncio.sleep(0.4)
        await asyncio.wait_for(client.ping(), 0.4)
        assert client.closed is None, "the client had no time to read the response"
        await client.until(lambda: ended(client), 3, "close")
    client = await raw(target, [("u0", SETTINGS, False), ("c0", GET, True)],
                       lambda client: ended(client) and 0 in client.streams)
    assert client.streams[7] == b"\x02" and client.streams[11] == b"\x03", client.streams
    # The request may arrive one octet at a time, with frames to ignore around it.
    octets = frame(0x21, b"reserved") + GET + frame(0x1F * 5 + 0x21)
    inputs = [("u0", SETTINGS[:1], False), ("u1", b"\x40", False), ("u1", b"\x54push", False), ("u0", SETTINGS[1:], False),
              *(("c0", octets[at:at + 1], at == len(octets) - 1) for at in range(len(octets)))]
    client = await raw(target, inputs, lambda client: client.streams.get(0, b"").endswith(b"\x00\x02ok"))
    assert client.closed_by_server in (None, NO_ERROR)
    # Octets that the server throws away return their flow control credit.
    client = await raw(target, [("c0", GET + frame(0x21, b"x" * 400_000), True)],
                       lambda client: client.streams.get(0, b"").endswith(b"\x00\x02ok"))
    assert client.closed_by_server in (None, NO_ERROR)


async def errors(target):
    cases = [
        (FRAME_UNEXPECTED, ("c0", frame(0, b"x"), False)),
        (FRAME_UNEXPECTED, ("c0", frame(4), False)),
        (FRAME_UNEXPECTED, ("c0", GET + frame(5, b"\x00\x00\x00"), False)),
        (FRAME_UNEXPECTED, ("c0", GET + frame(6), False)),
        (FRAME_UNEXPECTED, ("c0", GET + headers(base=((b"a", b"b"),)) + frame(0, b"x"), False)),
        (FRAME_ERROR, ("c0", GET + b"\x00\x05ab", True)),
        # Whatever refers to a dynamic table that does not exist.
        (QPACK_DECOMPRESSION_FAILED, ("c0", frame(1, b"\x03\x81\x10\x11"), False)),
        (QPACK_DECOMPRESSION_FAILED, ("c0", frame(1, b"\x00\x00\x80"), False)),
        (QPACK_DECOMPRESSION_FAILED, ("c0", frame(1, b"\x00\x00\xff\x24"), False)),
        (QPACK_ENCODER_STREAM_ERROR, ("u0", b"\x02\x3f\xbd\x01", False)),
        (QPACK_DECODER_STREAM_ERROR, ("u0", b"\x03\x80", False)),
        (MISSING_SETTINGS, ("u0", b"\x00" + frame(7, b"\x00"), False)),
        (FRAME_UNEXPECTED, ("u0", SETTINGS + frame(4), False)),
        (SETTINGS_ERROR, ("u0", b"\x00" + frame(4, b"\x02\x00"), False)),
        (SETTINGS_ERROR, ("u0", b"\x00" + frame(4, b"\x06\x01\x06\x01"), False)),
        (ID_ERROR, ("u0", SETTINGS + frame(13, b"\x05") + frame(13, b"\x04"), False)),
        (ID_ERROR, ("u0", SETTINGS + frame(3, b"\x00"), False)),
        (STREAM_CREATION_ERROR, ("u0", b"\x01\x00", False)),
        (CLOSED_CRITICAL_STREAM, ("u0", SETTINGS, True)),
    ]
    for code, given in cases:
        await expect_close(target, code, given)
    await expect_close(target, STREAM_CREATION_ERROR, ("u0", SETTINGS, False), ("u1", SETTINGS, False))

    # These cost one request, not the connection.
    get = ((b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/healthz"))
    for code, given in [
        (REQUEST_INCOMPLETE, b""),
        (MESSAGE_ERROR, headers(base=get[:3])),
        (MESSAGE_ERROR, headers((b"Upper", b"x"))),
        (MESSAGE_ERROR, headers((b"connection", b"close"))),
        (MESSAGE_ERROR, headers((b"content-length", b"3")) + frame(0, b"ab")),
        (MESSAGE_ERROR, headers((b"content-length", b"3")) + frame(0, b"abcd")),
    ]:
        await expect_reset(target, code, ("c0", given, True))
    # A request that the client gives up is over for the server too.
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        stream = client._quic.get_next_available_stream_id()
        client.write(stream, GET[:-3])
        await client.ping()
        client._quic.reset_stream(stream, REQUEST_CANCELLED)
        client.transmit()
        await client.until(lambda: stream in client.resets and ended(client), 3, "reset")
        assert client.resets == {stream: REQUEST_CANCELLED}, client.resets
    await early_resets(target)


async def early_resets(target):
    """Resets that arrive before any octet of a request."""
    config, port = target
    # The request is over, so the connection does not wait for its deadline.
    for stop_too in (False, True):
        async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
            stream = client._quic.get_next_available_stream_id()
            if stop_too:
                client._quic._get_or_create_stream_for_send(stream)
                client._quic.stop_stream(stream, REQUEST_CANCELLED)
                client.transmit()
                await client.ping()
            client._quic.reset_stream(stream, REQUEST_CANCELLED)
            started = time.monotonic()
            client.transmit()
            await client.until(lambda: stream in client.resets and ended(client), 3, "early reset")
            # ngtcp2 answers a STOP_SENDING with the peer's own code.
            assert client.resets == {stream: REQUEST_CANCELLED}, client.resets
            print(f"early reset: closed after {time.monotonic() - started:.2f} s")
    # Neither STOP_SENDING nor an untyped unidirectional stream ends anything.
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        uni = client._quic.get_next_available_stream_id(is_unidirectional=True)
        client._quic.reset_stream(uni, REQUEST_CANCELLED)
        client.transmit()
        await client.ping()
        await asyncio.sleep(0.2)
        assert GOAWAY not in client.streams.get(3, b"") and client.closed is None, client.streams
        client.write(client._quic.get_next_available_stream_id(), GET, True)
        await client.until(lambda: client.streams.get(0, b"").endswith(b"\x00\x02ok") and ended(client), 3, "uni reset")
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        stream = client._quic.get_next_available_stream_id()
        client._quic._get_or_create_stream_for_send(stream)
        client._quic.stop_stream(stream, REQUEST_CANCELLED)
        client.transmit()
        await client.ping()
        await asyncio.sleep(0.2)
        assert GOAWAY not in client.streams.get(3, b"") and client.closed is None, client.streams
        # The request is still handled, though its answer has nowhere to go.
        client.write(stream, GET, True)
        await client.until(lambda: ended(client), 3, "request after STOP_SENDING")


async def limits(target):
    # A field section over the limit is refused by its announced length alone.
    for given in (varint(1) + varint(65537), headers(*[(b"a", b"b")] * 300), headers((b"a", b"b" * 17_000))):
        client = await raw(target, [("c0", given, False)], lambda client: 0 in client.stops and 0 in client.streams and ended(client))
        # The head is one literal: static name 24, ":status", with value 431.
        assert client.stops == {0: NO_ERROR}, client.stops
        assert client.streams[0] == frame(1, b"\x00\x00\x5f\x09\x03431"), client.streams
    # Input without progress: empty and unknown frames, on both kinds of stream,
    # and more data than anybody needs to throw away.
    for given in (
        ("c0", GET + frame(0) * 3000, False),
        ("c0", frame(0x21) * 3000, False),
        ("u0", SETTINGS + frame(0x21) * 3000, False),
        ("u0", SETTINGS + (frame(7, b"\x00") + frame(13, b"\x00")) * 1500, False),
        ("u0", b"\x02" + b"\x20" * 3000, False),
        ("u0", b"\x03" + b"\x40" * 3000, False),
    ):
        await expect_close(target, EXCESSIVE_LOAD, given)
    # Unknown streams are refused one by one, up to the transport's limit.
    client = await raw(target, [(f"u{index}", b"\x21data", False) for index in range(10)],
                       lambda client: len(client.stops) == 10)
    assert set(client.stops.values()) == {STREAM_CREATION_ERROR} and client.closed_by_server is None
    # A body that nobody reads earns no more than the first window.
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        client.write(client._quic.get_next_available_stream_id(), GET + varint(0) + varint(1 << 20) + b"x" * 200_000)
        await asyncio.sleep(0.5)
        window = client._quic._streams[0].max_stream_data_remote
        assert window == 256 * 1024 and client.closed is None, (window, client.closed)


async def stalls(target):
    """Peers that stop inside a frame lose their slot at the deadline, and nobody waits for them."""
    config, port = target
    partial = [GET[:-3], frame(0x21, b"x" * 50)[:-1], GET + b"\x00\x7f\xff", b"\x01"]
    clients = [connect("127.0.0.1", port, configuration=config, create_protocol=Raw) for _ in partial]
    opened = [await client.__aenter__() for client in clients]
    started = time.monotonic()
    for client, data in zip(opened, partial):
        client.write(client._quic.get_next_available_stream_id(), data)
    for _ in range(5):
        assert (await exchange(target))[0] == b"200"
    assert time.monotonic() - started < EXCHANGE_TIMEOUT / 2, "a stalled peer delayed the others"
    await asyncio.sleep(EXCHANGE_TIMEOUT + 0.5 - (time.monotonic() - started))
    # The server says that the connections are over, and answers none of the requests.
    for client in opened:
        await client.until(lambda: client.closed is not None, 1, "deadline")
        assert client.closed == REQUEST_INCOMPLETE and 0 not in client.streams, (client.closed, client.streams)
        client._transport.close()

    # Nor does a client that takes only part of its response get told that all is well.
    client = await open_idle(target, ShortResponse)
    client.write(client._quic.get_next_available_stream_id(), GET, True)
    await client.until(lambda: client.closed is not None, EXCHANGE_TIMEOUT + 1, "response cut off")
    assert client.closed == INTERNAL_ERROR and len(client.streams[0]) == 9, (client.closed, client.streams)
    client._transport.close()


class ShortResponse(Raw):
    """Gives a response credit for 9 octets."""

    def __init__(self, quic, *args, **kwargs):
        super().__init__(quic, *args, **kwargs)
        quic._local_max_stream_data_bidi_local = 9
        quic._write_stream_limits = lambda *args, **kwargs: None


class NoControlCredit(Raw):
    """Gives the server's unidirectional streams no credit."""

    def __init__(self, quic, *args, **kwargs):
        super().__init__(quic, *args, **kwargs)
        quic._local_max_stream_data_uni = 0


class LossyPath(asyncio.DatagramProtocol):
    """Relays datagrams between one client and the server, except those that `drop` picks."""

    def __init__(self, server, drop):
        self.server, self.drop, self.client = server, drop, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        from_server = address[1] == self.server[1]
        if not from_server:
            self.client = address
        if not self.drop(from_server, time.monotonic()):
            self.transport.sendto(data, self.client if from_server else self.server)


async def losses(target):
    """The outcome of a request, GOAWAY and the close arrive in this order whatever the network drops first."""
    config, port = target
    get = ((b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/healthz"))
    outcomes = {
        "response": (GET, lambda client: client.streams.get(0, b"").endswith(b"\x00\x02ok")),
        "431": (headers((b"a", b"b" * 17_000)), lambda client: client.streams.get(0, b"").endswith(b"431")),
        "reset": (headers((b"Upper", b"x"), base=get), lambda client: client.resets == {0: MESSAGE_ERROR}),
    }
    for name, (request, delivered) in outcomes.items():
        # Drops for a while: everything from the server, then everything from the
        # client but its request. Or the first datagrams that answer the request.
        for kind in ("server", "client", "first", "first three"):
            state = {"sent": None, "seen": 0}

            def drop(from_server, now):
                if state["sent"] is None:
                    return False
                if kind in ("server", "client"):
                    return from_server == (kind == "server") and 0.02 * (kind == "client") < now - state["sent"] < 0.4
                state["seen"] += from_server
                return from_server and state["seen"] <= (1 if kind == "first" else 3)

            loop = asyncio.get_running_loop()
            path, _ = await loop.create_datagram_endpoint(lambda: LossyPath(("127.0.0.1", port), drop), ("127.0.0.1", 0))
            local = path.get_extra_info("sockname")[1]
            async with connect("127.0.0.1", local, configuration=config, create_protocol=Raw) as client:
                await client.until(lambda: client.streams.get(3), 3, name)
                await asyncio.sleep(0.05)
                state["sent"] = time.monotonic()
                client.write(client._quic.get_next_available_stream_id(), request, True)
                await client.until(lambda: client.closed is not None, 4.5, (name, kind))
                assert delivered(client) and ended(client), (name, kind, client.closed, client.resets, client.streams)
            path.close()


async def reuse(target):
    """Finished connections that the client leaves open do not keep new ones out."""
    config, port = target
    opened, started = [], time.monotonic()
    for _ in range(20):
        client = await open_idle(target)
        client.write(client._quic.get_next_available_stream_id(), GET, True)
        await client.until(lambda: 0 in client.streams, 1, "one of many")
        opened.append(client)
    # Eight slots that each waited for their client would take over two seconds.
    assert time.monotonic() - started < 1.5, time.monotonic() - started
    # Nor does one that came from the same UDP port.
    path, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: LossyPath(("127.0.0.1", port), lambda from_server, now: False), ("127.0.0.1", 0))
    local = path.get_extra_info("sockname")[1]
    for _ in range(2):
        started = time.monotonic()
        client = await open_idle((config, local))
        client.write(client._quic.get_next_available_stream_id(), GET, True)
        await client.until(lambda: client.streams.get(3, b"").endswith(GOAWAY), 1, "same port")
        assert time.monotonic() - started < 0.6, time.monotonic() - started
        await asyncio.sleep(0.1)
        opened.append(client)
    for client in opened:
        client._quic.close()
        client.transmit()
        client._transport.close()
    path.close()

    # Nor do clients to which the server cannot send its GOAWAY.
    opened = []
    for _ in range(8):
        client = await open_idle(target, NoControlCredit)
        client.write(client._quic.get_next_available_stream_id(), GET, True)
        await client.until(lambda: 0 in client.streams, 1, "no credit for GOAWAY")
        opened.append(client)
    started = time.monotonic()
    assert (await exchange(target))[0] == b"200"
    assert time.monotonic() - started < 0.6, time.monotonic() - started
    for client in opened:
        while client.closed is None and time.monotonic() - started < 2.5:
            client._quic.send_ping(0)
            client.transmit()
            await asyncio.sleep(0.05)
        assert client.closed == NO_ERROR and 3 not in client.streams, (client.closed, client.streams)
        client._transport.close()


class Handshake:
    """A client that sends its first flight and then only listens."""

    def __init__(self, target, **options):
        config, port = target
        config = replace(config, **options)
        self.port, self.quic = port, QuicConnection(configuration=config)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.quic.connect(("127.0.0.1", port), now=time.monotonic())
        self.datagrams = 0
        for data, address in self.quic.datagrams_to_send(now=time.monotonic()):
            self.sock.sendto(data, address)
            self.datagrams += 1

    def close_code(self, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.quic.receive_datagram(self.sock.recv(4096), ("127.0.0.1", self.port), now=time.monotonic())
            except socket.timeout:
                pass
            if self.quic._close_event:
                self.sock.close()
                return self.quic._close_event.error_code
        raise AssertionError("no close")


async def open_idle(target, protocol=Raw):
    config, port = target
    context = connect("127.0.0.1", port, configuration=config, create_protocol=protocol)
    client = await context.__aenter__()
    client.context = context  # Collecting it would close the connection.
    return client


def forge(client, payload):
    """Sends frames that aioquic would not, in a 1-RTT packet of the connection."""
    quic = client._quic
    number, quic._packet_number = quic._packet_number, quic._packet_number + 1
    header = b"\x43" + quic._peer_cid.cid + number.to_bytes(4, "big")
    client._transport.sendto(quic._cryptos[Epoch.ONE_RTT].encrypt_packet(header, payload, number),
                             quic._network_paths[0].addr)


async def connection_ids(target, backend):
    """A client that retires more connection IDs than the server remembers loses
    its own connection, and nobody else does."""
    bystander, attacker = await open_idle(target), await open_idle(target)
    # The server knows four IDs by now, numbers 0 to 3.
    await asyncio.wait_for(attacker.ping(), 1)
    # Two frames that each replace every ID, and then in turn three that add one
    # and one that replaces all four. The last goes over the limit, and the ID
    # in use is among those that it retires.
    payload = b""
    for at in range(14):
        number = 4 + at
        retired_below = number if at < 2 or at % 4 == 1 else number - (at - 2) % 4 - 1
        cid = bytes([number] * 8)
        # The client has to know the one that the answer comes to.
        attacker._quic._host_cids.append(QuicConnectionId(cid=cid, sequence_number=number))
        attacker._quic._host_cid_seq = number + 1
        payload += bytes([0x18, number, retired_below, 8]) + cid + bytes([number] * 16)
    sent = time.monotonic()
    forge(attacker, payload)
    assert (await exchange(target))[0] == b"200"
    bystander.write(bystander._quic.get_next_available_stream_id(), GET, True)
    await bystander.until(lambda: bystander.streams.get(0, b"").endswith(b"\x00\x02ok"), 2, "bystander")
    bystander._quic.close()
    bystander.transmit()
    bystander._transport.close()
    await attacker.until(lambda: attacker.closed is not None, EXCHANGE_TIMEOUT + 1.5, "connection ID limit")
    after = attacker.closed_at - sent
    print(f"connection ID limit: {hex(attacker.closed)} after {after:.2f} s", flush=True)
    if backend == "zig":
        # The Zig engine gives the reason at once, long before the deadline.
        assert attacker.closed == CONNECTION_ID_LIMIT_ERROR and after < EXCHANGE_TIMEOUT / 2, (hex(attacker.closed), after)
    else:
        # With ngtcp2 the server says nothing before the time for the exchange is over.
        assert attacker.closed in (CONNECTION_ID_LIMIT_ERROR, NO_ERROR), hex(attacker.closed)
    attacker._transport.close()


async def farewells(target):
    """Connections without a request also hear when the server gives them up."""
    # TLS refuses this one in the datagram that would open the connection.
    refused = Handshake(target, alpn_protocols=["foo"], max_datagram_size=1900)
    assert refused.datagrams == 1 and refused.close_code(1) == NO_APPLICATION_PROTOCOL
    handshake = Handshake(target)
    idle = await open_idle(target)
    await idle.until(lambda: idle.closed is not None, EXCHANGE_TIMEOUT + 1.5, "idle until the deadline")
    assert idle.closed == NO_ERROR, idle.closed
    idle._transport.close()
    assert handshake.close_code(2) == CONNECTION_REFUSED

    # Eight idle connections fill the server. A ninth takes the place of the oldest.
    clients = [await open_idle(target) for _ in range(8)]
    await asyncio.sleep(1.2)
    assert (await exchange(target))[0] == b"200"
    await clients[0].until(lambda: clients[0].closed is not None, 1, "replaced")
    assert clients[0].closed == NO_ERROR and all(client.closed is None for client in clients[1:])
    for client in clients:
        client._quic.close()
        client.transmit()
        client._transport.close()


async def drain(target, proc):
    """A server that shuts down tells every connection."""
    idle = await open_idle(target)
    handshake = Handshake(target)
    await asyncio.sleep(0.1)
    proc.terminate()
    assert handshake.close_code(1) == CONNECTION_REFUSED
    await idle.until(lambda: idle.closed is not None, 2, "drain")
    assert idle.closed == NO_ERROR, idle.closed
    idle._transport.close()


def main(binary, backend):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with TemporaryDirectory() as tmp:
        proc = subprocess.Popen([binary, "--port", str(port), "--h3-max", "1000000"], cwd=tmp)
        try:
            for _ in range(300):
                assert proc.poll() is None, proc.returncode
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost",
                                       verify_mode=ssl.CERT_NONE, idle_timeout=30)
            target = (config, port)
            for check in (requests, errors, limits, stalls, losses, reuse, connection_ids, farewells):
                started = time.monotonic()
                asyncio.run(check(target, backend) if check is connection_ids else check(target))
                asyncio.run(requests(target))
                assert proc.poll() is None, proc.returncode
                print(f"{check.__name__}: ok in {time.monotonic() - started:.1f} s", flush=True)
            asyncio.run(drain(target, proc))
            print("drain: ok", flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        assert proc.returncode in (0, -15), proc.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--quic-backend", required=True, choices=("zig", "ngtcp2"),
                        help="the -Dquic-backend that the server was built with")
    arguments = parser.parse_args()
    main(str(arguments.binary.resolve()), arguments.quic_backend)
