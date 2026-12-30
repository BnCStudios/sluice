# Security Policy

## Supported Versions

Security fixes are applied to the latest `0.5.x` release line on `main`.

| Version | Supported |
| :--- | :--- |
| `0.5.x` (`main`) | Yes |
| `< 0.5.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, use [GitHub Private Vulnerability Reporting](https://github.com/BnCStudios/sluice/security/advisories/new) on this repository to submit a confidential report.

When reporting an issue, please include:
1. The affected package(s) (`http-wire`, `tls`, `pki`, `http-server`, `client`, `acme`, etc.) and build profile (`-Dprofile=core|tls|h2|full`).
2. A minimal reproduction input, `SimNet` test case, or `sluice-audit` probe demonstrating the behavior.
3. The expected security invariant vs. the observed behavior.

We review reports promptly and coordinate fixes alongside an updated regression test in `zig build test`, `zig build audit`, and `zig build live-audit`.

## TLS engine

Builds with TLS use the Zig engine in `packages/tls/zig_tls` unless they are built with `-Dtls-backend=aws-lc`, which selects AWS-LC's `libssl`. Say in a report which one the build uses. If a problem is in the Zig engine only, a build with `-Dtls-backend=aws-lc` avoids it without other changes. The README lists where the Zig engine is stricter than `libssl` on purpose; a peer that it refuses there is not a vulnerability, but one that it accepts and `libssl` refuses may be.

CI runs the package tests, the server's end-to-end tests, AWS-LC's protocol tests, a call-by-call comparison with `libssl` and connections with OpenSSL and Go against the Zig engine on every change, and tlsfuzzer and TLS-Anvil every night.

## Revocation & Handover

Certificate revocations are held in memory and do **not** survive a restart. When replacing a serving process (`A`) with a new generation (`B`, started with `--start-paused`):

1. Serialize (or freeze) configuration and revocation writes until cutover completes. Apply routes to `B` via `/admin/routes/apply` (with ETag and idempotency key) and install each PEM bundle at `/admin/sni/<host>`.
2. Replay **all** revocations on `B` before calling `POST /admin/activate`: replay `POST /admin/cluster/revoke-sync/:version/:serial` in order starting at version `1`, and separately reapply any direct additions made via `POST /admin/revocations/add` (those do not advance `revocation_version`). If you cannot account for every revocation or an intervening write occurred, keep `A` serving and `B` paused until every update is applied and confirmed on `B`.
3. Verify `GET /admin/handover` on `B`, then activate with `POST /admin/activate` using `B`'s route and SNI generations (and optional `identity_sha256` / `revocation_version` checks). Remember that `revocation_version` alone does not prove completeness if direct additions were used.
4. Confirm `B` is active, healthy, and serving the intended configuration (if the activation reply is lost, re-read `B`'s state). Then switch the admin target to `B` and drain `A` via `POST /admin/drain` with an explicit positive `--drain-timeout-ms`. If `B` fails verification, drain `B` and keep `A` serving. Resume writes only after cutover completes, against the confirmed active generation.
5. For urgent revocations, update every serving generation in place or isolate stale generations immediately. `POST /admin/drain` only stops new accepts; existing held connections (including WebSockets) continue until `--drain-timeout-ms` expires.
