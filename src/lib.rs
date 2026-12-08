//! OneSay Rust SDK (`onesay-sdk`).
//!
//! Zero external crate dependencies and `#![forbid(unsafe_code)]`:
//! - [`control`]: Deterministic OpenAPI-generated Control API spec & models, thread-safe
//!   `OneSayControlClient` & `OneSayServerClient`, bounded pure-`std` HTTP/1.1 loopback transport
//!   plus pluggable `HttpTransport`, canonical JSON & Consent SHA-256 digests, RFC 8628 hardware
//!   companion QR pairing, and constant-time Standard Webhooks HMAC-SHA256 verification.
//! - [`rtc`]: LiveKit-native pre-join `OneSayTokenSource` (Guest, Authenticated, Device),
//!   monotonic `(state, epoch)` `OneSayConsentStateMachine` & `OneSayConsentObserver`, opt-in
//!   15 s `OneSayE2eeKeyPoller` with RFC 5869 HKDF-SHA256, post-disconnect `fetch_call_end_reason`,
//!   and transparent `connect_with_token_source` composition with unmodified upstream
//!   [`livekit/rust-sdks`](https://github.com/livekit/rust-sdks) `livekit::Room::connect`.
//! - [`crypto`]: Pure-`std` RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256,
//!   constant-time byte comparison, Base64, buffer zeroization, and RFC 3339 UTC timestamp utilities.

#![forbid(unsafe_code)]

pub mod control;
pub mod crypto;
pub mod rtc;

pub use control::{
    OneSayClientConfig, OneSayControlClient, OneSayError, OneSayServerClient,
};
pub use control::generated_spec::OneSayEnvironment;
pub use rtc::{
    connect_with_token_source, connect_with_token_source_async, fetch_call_end_reason,
    OneSayConsentObserver, OneSayConsentStateMachine, OneSayE2eeKeyPoller, OneSayTokenSource,
};
