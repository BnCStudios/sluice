# sluice

Composable, single-binary Zig 0.17.1+ networking and application server stack (`v0.5.2`).

`sluice` gives you a single-threaded, zero-allocation-hot-path event pump architecture with opt-in C protocol cores. Pick only the transport tier you need, from pure Zig with zero C dependencies and zero libc (`-Dprofile=core`, the default on every target) up to full in-process TLS 1.3 + HTTP/2 + QUIC/HTTP/3 (`-Dprofile=full`). Live `Poller` (`poll` / `WSAPoll`) and deterministic `SimNet` replay run on the same state machine.

## Quick Start

Add `sluice` to `build.zig.zon`:

```sh
zig fetch --save "https://github.com/BnCStudios/sluice/archive/refs/tags/v0.5.2.tar.gz"
```

Import it in `build.zig` with the profile you need (`.core` is the default if omitted):

```zig
const sluice_dep = b.dependency("sluice", .{
    .target = target,
    .optimize = optimize,
    .profile = .full, // or .tls, .h2, .core
});
exe.root_module.addImport("sluice", sluice_dep.module("sluice"));
```

## Transport Profiles (`v0.5.2`)

**C is opt-in.** All C dependencies (AWS-LC, `ngtcp2`) are `.lazy = true` in `build.zig.zon` and are only fetched and compiled when requested.

| Profile | C Dependencies | Included Transports & Pumps |
| --- | --- | --- |
| `-Dprofile=core` (default) | None (0 C deps, 0 libc) | `Poller`, `TcpPump`, UDP `SluicePump`, `HttpPump` (HTTP/1.1, `ws://`, SSE, streaming bodies), `fetch` (HTTP/HTTPS), `HttpConnection` (HTTP/2 and HTTP/1.1 client), `h2_session` |
| `-Dprofile=tls` | AWS-LC (`libcrypto` linked for cert/key ops) | Everything in `core` + `TlsPump` (TLS 1.3, `wss://`, cert hot-swap), `requestTls13`, `LoopbackMtlsHarness`, SPKI SHA-256 pinning |
| `-Dprofile=h2` | AWS-LC (`libcrypto` linked for cert/key ops) | Everything in `tls` + ALPN HTTP/2 stream multiplexing on `TlsPump` |
| `-Dprofile=full` | AWS-LC + `ngtcp2` | Full stack including QUIC v1 / HTTP/3 |

Upgrading from older versions: if you relied on the previous default of `full`, pass `.profile = .full` (or `.tls` / `.h2`) in `build.zig` and `-Dprofile=full` to `zig build`.

## Zig Backends (TLS, Crypto, QUIC, PKI)

- `-Dtls-backend=zig|aws-lc`: Zig TLS 1.3 engine is the default; keep libssl behind `-Dtls-backend=aws-lc`. `libcrypto` remains linked for certificate and key operations.
- `-Dcrypto-backend=zig|aws-lc`: **experimental and unaudited** pure-Zig cipher backend for the Zig TLS and QUIC engines (`packages/crypto_zig`); requires `-Dtls-backend=zig` (and `-Dquic-backend=zig` for QUIC). AWS-LC remains the default.
- `-Dquic-backend=zig|ngtcp2`: experimental Zig QUIC v1 engine (`packages/quic_zig`); `ngtcp2` stays the default.
  - Sends datagrams up to 1200 bytes (no PMTUD) and omits connection migration, 0-RTT, `NEW_TOKEN`, QUIC v2, and ECN marking.
- `packages/pki_zig`: experimental, unaudited Zig X.509 library tested with `x509-limbo`, fuzzing, and AWS-LC. Unused by default, but under `-Dcrypto-backend=zig` it validates provisioned mTLS identities, newly issued ACME certificates, and hostname-installed certificates (which changes certificate acceptance rules compared to AWS-LC).

## Builds & Checks

```sh
# Full core audit (pure Zig, zero C, zero libc)
zig build audit -Dprofile=core --summary all

# TLS / HTTP/2 / HTTP/3 profiles
zig build test -Dprofile=tls --summary all
zig build test -Dprofile=h2 --summary all
zig build test -Dprofile=full --summary all

# Static musl release without getenv() inside AWS-LC (default on musl release)
zig build aws-lc-no-getenv-test -Dprofile=tls -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe

# Deterministic QUIC loss simulation
zig build quic-sim -Dprofile=core -- --scenario chaos --seed 7

# Verify pure-Zig modules stay C-free and WebAssembly-compatible
zig build wasm-check
zig build c-free-check -Dtarget=x86_64-linux-gnu
```

For airgapped CI containers: `-Dprofile=core` needs no network fetches at all. For `tls`, `h2`, or `full`, pre-warm once with `zig build --fetch=all` and pass `ZIG_GLOBAL_CACHE_DIR=/opt/zig-cache`.

## Packages

| Package | Responsibility |
| --- | --- |
| `packages/core-io` | Cross-platform `Poller`, `TcpPump`, `SluicePump`, `TimerWheel`, deterministic `SimNet`, `PROXY` v2, GSO/QUIC-LB |
| `packages/tls` | Atomic `HostTlsPolicy` / `CertBundle`, `RevocationList`, external `Signer` hook, `secureZero` wiping, Zig TLS |
| `packages/pki` | AWS-LC X.509 v3 CA/leaf helpers, PEM codec, SPKI/cert SHA-256 pin verification, `LoopbackMtlsHarness` |
| `packages/pki_zig` | Experimental, unaudited Zig X.509 library tested with `x509-limbo`, fuzzing, and AWS-LC (used under `-Dcrypto-backend=zig`) |
| `packages/crypto_zig` | Experimental, unaudited pure-Zig cryptographic primitives for `-Dcrypto-backend=zig` |
| `packages/cluster` | Multi-node cluster state and coordination helpers |
| `packages/ingress` | Ingress routing, policy, and connection admission helpers |
| `packages/http-wire` | RFC 9112 HTTP/1.1, chunked/SSE/multipart, C-free HTTP/2 (`h2_session`), QPACK/HTTP/3 (`h3_session`), `ngtcp2` bindings |
| `packages/brotli` | Pure-Zig streaming brotli (RFC 7932) decoder with output, expansion, and window limits |
| `packages/content-coding` | Bounded `gzip`, `deflate`, `br`, and `zstd` decoding over any `std.Io.Reader` |
| `packages/http-middleware` | Traversal-safe static files, `ETag`/`Range`, CORS, CSRF, HSTS/`Alt-Svc`, HMAC-SHA256, rate limiting |
| `packages/http-server` | `comptime` router, `StreamPump`, `HttpPump`, `TlsPump`, graceful drain, load shedding, Admin API, mTLS auth |
| `packages/acme` | Sans-IO ACME v2 state machine, HTTP-01 challenge responders, renewal scheduling |
| `packages/client` | `fetch` (HTTP/HTTPS), `HttpConnection` (HTTP/2 + HTTP/1.1), `requestHttp1`, `requestTls13`, `SsrfPolicy`, Happy Eyeballs v2 |
| `packages/telemetry` | W3C `traceparent`, `SpanRing`, latency histograms, Prometheus formatter, OTLP/HTTP JSON exporter |
| `packages/realtime` | RFC 6455 WebSocket codec, SSE formatter, WHIP/WHEP helpers |
| `packages/webrtc` | Sans-IO WebRTC adapter, STUN Binding responder, loopback TURN credential fixture |
| `packages/quic_zig` | Experimental Zig QUIC v1 engine matching the `ngtcp2` API surface used by `http-wire` |

## Binaries & Security

CLI binaries (`sluice-server`, `sluice-client`, `sluice-load`, `sluice-audit`) support `--help` for all runtime flags. For security reporting and certificate revocation/handover procedures, see [SECURITY.md](SECURITY.md). For contributor conventions and build/test lanes, see [AGENTS.md](AGENTS.md).

## License

See [LICENSE](LICENSE), `licenses/`, and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
