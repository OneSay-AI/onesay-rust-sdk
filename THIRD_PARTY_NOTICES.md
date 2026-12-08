# Third-party notices

This SDK's own source is licensed under Apache-2.0; see `LICENSE`. Its core Rust crate (`onesay-sdk`) depends solely on the Rust standard library (`std`) and vendors zero third-party source code.

When connecting directly to LiveKit WebRTC rooms or production HTTPS endpoints, your application Cargo workspace may resolve unmodified upstream crates such as the ones below under their own licenses. Applications that link or distribute them must retain their notices.

| Package | Version | License | Source |
| --- | --- | --- | --- |
| `livekit` (`livekit/rust-sdks`, optional application dependency) | >= 0.7 | Apache-2.0 | https://github.com/livekit/rust-sdks |

Each optional upstream crate brings in its own transitive dependencies recorded in your application's `Cargo.lock`. Read each upstream repository's `LICENSE` and `NOTICE` files for full transitive license terms.
