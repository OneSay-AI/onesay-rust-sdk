# Changelog

[English](CHANGELOG.md) | [简体中文](CHANGELOG.zh-CN.md)

## 0.2.0 (preview)

### Changed

- **Device mode defaults to the Agent profile `call`.** `rtc::DEFAULT_DEVICE_AGENT_PROFILE` is now `call`: the Environment's realtime AI Agent and the one Agent profile OneSay offers. The earlier default, `voice.realtime.v1`, is not an Agent profile, so no Agent joined those calls. The service refuses any other profile with 404 `resource_not_found` (`details.resource` is `agent_profile`) before it creates anything.
- **Generated OpenAPI spec and models updated for Contract Protocols 5–8.** Regenerated `generated_spec.rs` and `generated_models.rs` with served Contract Protocols `&[5, 6, 7, 8]`, `getRTCMediaKeys` protocol declaration support, published Agent Profile error codes and grants, and generation-based `RtcMediaKeysResource` (`key_model`, `current_key`, optional `keys` and `expires_at`) DTO updates.
- **Null-safe E2EE key poller and stamped `0.2.0` crate version.** `E2eeKeyPoller` now safely handles optional `keys` lists in generation-based `RtcMediaKeysResource` responses, and exported `Cargo.toml` stamps `version = "0.2.0"`.

## 0.1.0 (preview)

The initial preview release of OneSay Rust SDK (`onesay-sdk`, `OneSay-AI/onesay-rust-sdk`). APIs may change during 0.x.

### Added

- **Zero-dependency core (`onesay-sdk`, Rust edition 2021, `#![forbid(unsafe_code)]`):** Pure `std` RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, constant-time byte comparison, RFC 4648 Base64, buffer zeroization, and bounded HTTP/1.1 loopback transport (`StdHttpTransport`) alongside a pluggable `HttpTransport` trait for production TLS clients (`reqwest`, `hyper`, or `ureq`).
- **`onesay_sdk::control`:** Deterministic OpenAPI-generated operation descriptors, `OneSayEnvironment` (`production`, `custom`), served contract protocol registry digests, canonical error codes, typed JSON models, thread-safe `OneSayControlClient` (rejecting `osp_*` server keys at construction and on every `TokenProvider` call) and backend `OneSayServerClient`, canonical JSON and Consent SHA-256 helpers, `AuthorityRevision`, `Idempotency-Key` validation, RFC 8628 hardware companion QR pairing helpers, and Standard Webhooks HMAC-SHA256 verification with multi-secret rotation and replay tolerance.
- **`onesay_sdk::rtc`:** Thread-safe `OneSayTokenSource` (Guest with in-memory `rejoin_secret` rotation and `clear_secrets()`, Authenticated with HTTP 202 `:ready-<n>` polling and 255-byte precheck, Device with zero `OneSay-Registry-Digest`), monotonic `(state, epoch)` `OneSayConsentStateMachine` and `OneSayConsentObserver`, opt-in 15 s `OneSayE2eeKeyPoller` pre-loading future epochs before active epochs with transient HTTP/429 key retention, post-disconnect `fetch_call_end_reason`, and transparent `connect_with_token_source` / `connect_with_token_source_async` helpers for unmodified upstream `livekit::Room::connect`.
- **Example:** Offline-runnable `examples/voice_agent_quickstart.rs` demonstrating `OneSayTokenSource`, transparent upstream `livekit::Room::connect` handoff, monotonic visitor consent, and RFC 8628 hardware pairing.

### Known limits

- The built-in zero-dependency `StdHttpTransport` supports loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`) only; production HTTPS calls require injecting a TLS-backed `HttpTransport` implementation (for example wrapping `reqwest`, `hyper`, or `ureq`) via `OneSayClientConfig::with_transport`.
- Live WebRTC media connections require adding the unmodified upstream `livekit` crate (`https://github.com/livekit/rust-sdks`) to your application's `Cargo.toml`.
- Legacy non-LiveKit Task WebSocket binary dictation is intentionally excluded from this crate.
