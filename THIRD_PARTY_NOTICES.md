# Third-party notices

Sluice is MIT licensed (see [LICENSE](LICENSE)). This file lists the third-party code that a build links, with the license texts to ship beside a binary. The texts under `licenses/` and `vendor/aws-lc/LICENSE` are copied unchanged from the pinned sources.

## What each profile links

| Build | Third-party code in the binary |
| --- | --- |
| `-Dprofile=core` (default) | Zig |
| `-Dprofile=tls` | Zig, AWS-LC |
| `-Dprofile=h2` | Zig, AWS-LC |
| `-Dprofile=full` | Zig, AWS-LC, ngtcp2 |

`-Dtls=true` adds AWS-LC, `-Dh2=true` adds nothing (HTTP/2 is Zig), `-Dquic=true` adds ngtcp2 (nothing with `-Dquic-backend=zig`), and `-Dc_cores=true` is everything in `full`.

The `brotli` module is Zig source in every profile. A binary that uses it also carries google/brotli's static dictionary. The HTTP client refers to it, so a binary with the client can carry the dictionary even when it never turns on content decoding; the optimizer removes it from some builds.

## Zig

The Zig standard library is compiled into every binary. The `verified_tls_client` module is also derived at build time from the compiler's `std/crypto/tls/Client.zig`.

- MIT: [licenses/zig/LICENSE](licenses/zig/LICENSE) (Zig 0.17.1)

The other runtimes Zig can link, libc++ with its C++ ABI and unwinder for libssl and musl for static Linux builds, are not copied here. Their notices ship with the Zig distribution in `lib/libcxx/LICENSE.TXT`, `lib/libcxxabi/LICENSE.TXT`, `lib/libunwind/LICENSE.TXT` and `lib/libc/musl/COPYRIGHT`.

## google/brotli

The static dictionary `packages/brotli/dictionary.bin`, taken from [v1.2.0](https://github.com/google/brotli/tree/v1.2.0). Carried by any binary with the `brotli` module's decoder, including through the HTTP client, in every profile. Some of the test vectors in `packages/brotli/testdata` are from the same release; no binary carries them.

- MIT: [licenses/brotli/LICENSE](licenses/brotli/LICENSE)

## BearSSL

The software AES in `packages/crypto_zig/aes_soft.zig` lays out its data like `src/symcipher/aes_ct64*.c` of [BearSSL](https://www.bearssl.org), compared at commit `7bea48e5e850ab4cafbe68d3765cdaba13a86d6f`. Only builds with `-Dcrypto-backend=zig` carry it.

- MIT: [licenses/bearssl/LICENSE.txt](licenses/bearssl/LICENSE.txt)

## AWS-LC

libcrypto and libssl, [v5.15.0](https://github.com/aws/aws-lc/tree/v5.15.0). `tls`, `h2` and `full` link libcrypto, and libssl only with `-Dtls-backend=aws-lc`.

- Apache-2.0, ISC and others, with its third-party notices: [licenses/aws-lc/LICENSE](licenses/aws-lc/LICENSE)
- [licenses/aws-lc/NOTICE](licenses/aws-lc/NOTICE)
- fiat-crypto (MIT): [licenses/aws-lc/fiat-LICENSE](licenses/aws-lc/fiat-LICENSE)
- s2n-bignum (Apache-2.0, ISC or MIT-0): [licenses/aws-lc/s2n-bignum-LICENSE](licenses/aws-lc/s2n-bignum-LICENSE) and [licenses/aws-lc/s2n-bignum-NOTICE](licenses/aws-lc/s2n-bignum-NOTICE)

The jitterentropy library named in AWS-LC's LICENSE is not compiled: these builds define `DISABLE_CPU_JITTER_ENTROPY`.

## ztls build recipe

`vendor/aws-lc` builds AWS-LC with the Zig build system. It comes from [ztls](https://github.com/lalinsky/ztls) at commit `4acfdd9f4669d81bce21a6928ce47049fbab15d0`. It is build code: no ztls code is linked into a binary.

- MIT: [vendor/aws-lc/LICENSE](vendor/aws-lc/LICENSE)

## ngtcp2

[v1.26.0](https://github.com/ngtcp2/ngtcp2/tree/v1.26.0), with its BoringSSL crypto glue. Linked by `full`.

- MIT: [licenses/ngtcp2/COPYING](licenses/ngtcp2/COPYING)
- PCG random number generator (Apache-2.0 or MIT), the notice from `lib/ngtcp2_pcg.c`: [licenses/ngtcp2/pcg-NOTICE](licenses/ngtcp2/pcg-NOTICE)
