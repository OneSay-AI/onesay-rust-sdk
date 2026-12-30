# Changelog

[English](CHANGELOG.md) | [简体中文](CHANGELOG.zh-CN.md)

## 0.2.2 (preview)

### Changed

- **Served Contract Protocols updated to 5–11 (`CURRENT_CONTRACT_PROTOCOL = 11`).** Regenerated `generated_spec.rs` and `generated_models.rs` with `SERVED_CONTRACT_PROTOCOLS = &[5, 6, 7, 8, 9, 10, 11]` and pinned digests for Contract Protocols 9, 10, and 11 (the SDK default `SDK_CONTRACT_PROTOCOL` remains `5`). `ListDevices` and `GetDevice` now admit the `OneSay-Registry-Digest` protocol declaration header, and device-principal `GetOwnDeviceConfiguration` no longer advertises `admits_registry_digest`.
- **`DeviceSummary` adds optional `call_setup` and `last_firmware_update` fields.** Callers declaring Contract Protocol 11 can read `call_setup` and `last_firmware_update` (`Option<BTreeMap<String, JsonValue>>`) on `listDevices` and `getDevice` responses.
- **Quickstart visitor Consent example updated for press-only confirmation.** Updated `docs/QUICKSTART.md` and `docs/QUICKSTART.zh-CN.md` so `grant_visitor_consent` and `withdraw_visitor_consent` run strictly inside the visitor's button-press handlers: one press sends one request, failures are shown as unconfirmed (never as declined and never retried by code), Consent is shown as withdrawn only after the request succeeds, and `rejoin_secret` stays inside the SDK.

## 0.2.1 (preview)

### Added

- **Typed device pairing start, poll, and device access token exchange methods.** `OneSayControlClient` and `OneSayServerClient` now expose `create_device_pairing` (`DevicePairingStartRequest`, with optional `application_type` for `esp32_device` or `desktop_app` and optional `gateway_host`), `poll_device_pairing` (`DevicePairingPollRequest`), and `exchange_device_access_token` (`POST /v1/device-access-tokens`).

### Changed

- **`onesay_sdk::crypto` migrated to audited standard crates (MSRV 1.88).** Replaced the pure-`std` cryptographic, encoding, zeroization, CSPRNG, and timestamp implementations in `onesay_sdk::crypto` with audited permissive-license crates (`sha2`, `hmac`, `zeroize`, `subtle`, `base64`, `hex`, `getrandom`, and `time`) while preserving the full public `onesay_sdk::crypto` API and `#![forbid(unsafe_code)]`. Buffer zeroization (`zeroize_slice`, `zeroize_vec`, and HKDF intermediates) now uses `zeroize` volatile stores (immune to LLVM dead-store elimination), constant-time verification uses `subtle::ConstantTimeEq`, and UUIDv4 generation uses OS CSPRNG entropy via `getrandom`.
- **`StdHttpTransport` backed by `ureq` with out-of-the-box `rustls` HTTPS support.** Replaced the hand-written `std::net::TcpStream` HTTP/1.1 loopback client with `ureq` (`>= 3.5`, `default-features = false`, default feature `rustls` enabling `rustls` + `ring` + `webpki-roots`, MSRV Rust 1.88 with `time`). Production `https://` requests now work out of the box without injecting a custom `HttpTransport`, while preserving all security invariants (`3xx` redirect refusal, streaming `max_response_bytes` limits, loopback-only plain `http://`, header/userinfo validation, explicit `proxy(None)`, and `--no-default-features` pure-Rust HTTP-only mode failing closed on `https://` with `sdk.tls_transport_required`).
- **`OneSayMediaKeyController` replaces `OneSayE2eeKeyPoller`.** Keys are read once before `Room::connect` (an error fails the join) and read again only on a server rotation notice (LiveKit data topic `onesay.e2ee.rotate` with no sender participant), on `RoomEvent::Reconnected`, or to self-heal after an E2EE failure state or a track from a publisher whose key is not installed. A failed background read retries with one-shot backoff (1, 2, 4, 8 and 16 s), then calls `failed` once; installed keys stay and the Room stays connected. The 15 s polling loop, `start` / `stop`, `DEFAULT_E2EE_POLL_INTERVAL`, `starts_at` activation scheduling, the clock hook, the HKDF re-derivation option, `E2eePollerStats`, `E2eeKeyPollErrorEvent`, `PollErrorCallback`, `UtcClockFn` and `MediaKeysFetcher` are removed: the raw 32-byte key goes to the LiveKit key provider, which derives its own keys. `E2eeKeyPollerConfig` becomes `MediaKeyControllerConfig` (`with_control`, `with_reader`); `MediaKeySink` is unchanged. Call `on_local_track_published` on `RoomEvent::LocalTrackPublished` so a later local track uses the active sender key index.
- **`LiveKitE2eeKeyProviderProfile` names the key derivation.** The new `key_derivation_algorithm` field (`LiveKitKeyDerivationAlgorithm::Hkdf` in `onesay_default()`) maps to upstream `KeyProviderOptions::key_derivation_algorithm`, which needs the `livekit` crate `>= 0.7.34`.
- **Media-only encryption.** The samples pass the E2EE options as `RoomOptions::e2ee`, which encrypts audio and video only, like the JavaScript SDK. Upstream's non-deprecated `encryption` field also encrypts data packets, which not every OneSay participant can read; `e2ee` is deprecated upstream, so the samples set it inside `#[allow(deprecated)]`.

### Fixed

- **E2EE frame keys match the other OneSay SDKs.** `LiveKitE2eeKeyProviderProfile` and the samples select `KeyDerivationAlgorithm::HKDF` and keep upstream's default ratchet salt, so each media key yields the same frame key as in the JavaScript, Swift, Go and C++ SDKs. Earlier builds left LiveKit's native default, PBKDF2, so in a mixed E2EE call this SDK and the others could not decrypt each other's media. A 0.2.1 client and a 0.2.0 client of this SDK cannot decrypt each other either: update every Rust participant of an E2EE call together.
- **A failed sender activation is retried.** The sender's keys count as installed only after `activate_sender_key_index` succeeds, so the next refresh after a failed activation installs and activates them again instead of skipping them.
- **E2EE media keys install from generation responses.** From Contract Protocol 7, `getRTCMediaKeys` answers with `key_model: "generation"` and a `current_key` on the sender and on each receiver, without the epoch `keys` list. The SDK read only `keys`, so it installed no key and still reported success. `OneSayMediaKeyController` installs each `current_key` (`key_index = key_generation % 16`), refuses a generation response whose entries carry no `current_key` with an `sdk.rtc_encryption` error (`resource_state_invalid`) instead of installing nothing, and still accepts the epoch response of Contract Protocols 5 and 6.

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
