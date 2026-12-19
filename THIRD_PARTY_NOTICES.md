# Third-party notices

This SDK's own source is licensed under Apache-2.0; see `LICENSE`. The `onesay-sdk` crate maintains `#![forbid(unsafe_code)]`, vendors zero third-party source code, and depends directly on an audited synchronous HTTP client (`ureq`, `default-features = false`, with the default `rustls` feature enabling built-in HTTPS/TLS) and audited permissive-license cryptographic, encoding, zeroization, CSPRNG, and timestamp crates (`base64`, `getrandom`, `hex`, `hmac`, `sha2`, `subtle`, `time`, and `zeroize`).

When compiling `onesay-sdk` or connecting directly to LiveKit WebRTC rooms, Cargo resolves unmodified upstream crates such as the ones below under their own licenses. Applications that link or distribute them must retain their notices.

| Package | Version | License | Source |
| --- | --- | --- | --- |
| `base64` (direct RFC 4648 Base64 dependency) | >= 0.23 | MIT OR Apache-2.0 | https://github.com/marshallpierce/rust-base64 |
| `getrandom` (direct OS CSPRNG dependency) | >= 0.2 | MIT OR Apache-2.0 | https://github.com/rust-random/getrandom |
| `hex` (direct lowercase hexadecimal encoder) | >= 0.4 | MIT OR Apache-2.0 | https://github.com/KokaKiwi/rust-hex |
| `hmac` (direct RFC 2104 HMAC dependency) | >= 0.12 | MIT OR Apache-2.0 | https://github.com/RustCrypto/MACs |
| `sha2` (direct RFC 6234 SHA-256 dependency) | >= 0.10 | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes |
| `subtle` (direct constant-time comparison dependency) | >= 2.6 | BSD-3-Clause | https://github.com/dalek-cryptography/subtle |
| `time` (direct RFC 3339 / RFC 9110 UTC timestamp parser) | >= 0.3 | MIT OR Apache-2.0 | https://github.com/time-rs/time |
| `ureq` (direct HTTP/HTTPS client dependency) | >= 3.5 | MIT OR Apache-2.0 | https://github.com/algesten/ureq |
| `zeroize` (direct DSE-proof memory zeroization dependency) | >= 1.8 | Apache-2.0 OR MIT | https://github.com/RustCrypto/utils |
| `rustls` (enabled by default `rustls` feature via `ureq/rustls`) | >= 0.23 | Apache-2.0 OR ISC OR MIT | https://github.com/rustls/rustls |
| `ring` (cryptographic provider enabled by default `rustls` feature) | >= 0.17 | Apache-2.0 AND ISC | https://github.com/briansmith/ring |
| `rustls-webpki` (certificate verification enabled by default `rustls` feature) | >= 0.103 | ISC | https://github.com/rustls/webpki |
| `webpki-roots` (Mozilla root CA bundle enabled by default `rustls` feature) | >= 1.0 | CDLA-Permissive-2.0 | https://github.com/rustls/webpki-roots |
| `livekit` (`livekit/rust-sdks`, optional application dependency) | >= 0.7.34 | Apache-2.0 | https://github.com/livekit/rust-sdks |

Disabling default features (`default-features = false`) omits the `rustls` TLS stack and leaves only the minimal pure-Rust `ureq` HTTP/1.1 and audited crypto/encoding/timestamp dependency closure (`MIT`, `MIT OR Apache-2.0`, `BSD-3-Clause`). Each upstream crate brings in its own transitive dependencies recorded in your application's `Cargo.lock`. Read each upstream repository's `LICENSE` and `NOTICE` files for full transitive license terms.
