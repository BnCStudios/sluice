# Security Policy

## Supported Versions

Security fixes are applied to the latest `0.4.x` release line on `main`.

| Version | Supported |
| :--- | :--- |
| `0.4.x` (`main`) | Yes |
| `< 0.4.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, use [GitHub Private Vulnerability Reporting](https://github.com/William-BnCRocks/sluice/security/advisories/new) on this repository to submit a confidential report.

When reporting an issue, please include:
1. The affected package(s) (`http-wire`, `tls`, `pki`, `http-server`, `client`, `acme`, etc.) and build profile (`-Dprofile=core|tls|h2|full`).
2. A minimal reproduction input, `SimNet` test case, or `sluice-audit` probe demonstrating the behavior.
3. The expected security invariant vs. the observed behavior.

We review reports promptly and coordinate fixes alongside an updated regression test in `zig build test`, `zig build audit`, and `zig build live-audit`.

## TLS engine

Builds with TLS use the Zig engine in `packages/tls/zig_tls` unless they are built with `-Dtls-backend=aws-lc`, which selects AWS-LC's `libssl`. Say in a report which one the build uses. If a problem is in the Zig engine only, a build with `-Dtls-backend=aws-lc` avoids it without other changes. The README lists where the Zig engine is stricter than `libssl` on purpose; a peer that it refuses there is not a vulnerability, but one that it accepts and `libssl` refuses may be.

CI runs the package tests, the server's end-to-end tests, AWS-LC's protocol tests, a call-by-call comparison with `libssl` and connections with OpenSSL and Go against the Zig engine on every change, and tlsfuzzer and TLS-Anvil every night.
