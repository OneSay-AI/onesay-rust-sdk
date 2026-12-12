<picture><source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="assets/banner-dark-640.png"><source media="(prefers-color-scheme: light) and (max-width: 600px)" srcset="assets/banner-light-640.png"><source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark-1280.png"><img alt="OneSay Rust SDK: realtime voice and Control API for Rust services and native apps" src="assets/banner-light-1280.png" width="100%"></picture>

# OneSay Rust SDK

Add OneSay realtime voice, AI Agent calls, Control API management, RFC 8628 hardware companion pairing, and Standard Webhooks HMAC-SHA256 verification to Rust services, robotics nodes, and native applications: deterministic OpenAPI-generated contracts, zero external crate dependencies, `#![forbid(unsafe_code)]`, and direct pre-join `OneSayTokenSource` composition with unmodified upstream [`livekit/rust-sdks`](https://github.com/livekit/rust-sdks) (`livekit::Room::connect`).

**Preview** · Rust Edition 2021 · Zero external crate dependencies · `#![forbid(unsafe_code)]` · [English](README.md) | [简体中文](README.zh-CN.md)

> APIs may change while this SDK is in preview.

## Features

| Capability | Summary |
| --- | --- |
| Zero-dependency safe core | `onesay-sdk` uses only the Rust standard library (`std`) with `#![forbid(unsafe_code)]`: built-in RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, constant-time comparison, bounded HTTP/1.1 loopback transport, and pluggable `HttpTransport` trait |
| Strict Client / Server separation | `OneSayControlClient` rejects `osp_*` server API keys at construction and on every `TokenProvider` call; `OneSayServerClient` explicitly supports trusted backend `osp_*` credentials |
| LiveKit `TokenSource` composition | `OneSayTokenSource`, `connect_with_token_source`, and `connect_with_token_source_async` hand zeroize-on-drop credentials straight to unmodified `livekit::Room::connect` without wrapping or hiding `livekit::Room` |
| Pre-join admission modes | Guest call links (`POST /v1/agent-calls/join` with in-memory `rejoin_secret` rotation and `clear_secrets()`), authenticated Room admission (`POST /v1/rtc/connections` with HTTP 202 `:ready-<n>` polling), and device-initiated calls (`POST /v1/devices/{device_id}/agent-calls`) |
| Visitor content consent | Thread-safe monotonic `(state, epoch)` `OneSayConsentStateMachine` and non-intrusive `OneSayConsentObserver` plus guest grant and withdraw helpers |
| Opt-in E2EE media-key polling | `OneSayE2eeKeyPoller` polls `/media-keys` every 15 s with built-in RFC 5869 `hkdf_sha256`, stages future epochs before active epochs, zeroizes temporary buffers, and retains keys across transient HTTP/429 errors |
| Standard Webhooks verification | Constant-time HMAC-SHA256 verification (`verify_webhook_headers`, `parse_webhook_event`) with multi-secret rotation and injectable `now_unix_secs` replay tolerance |
| Hardware companion pairing | RFC 8628 QR URL parser with Crockford Base32 normalization (`parse_pairing_qr_url`), `lookup_device_pairing`, `claim_device_pairing`, and `list_my_devices` |

## Modules

| Module | Purpose |
| --- | --- |
| `onesay_sdk::control` | OpenAPI-generated spec and DTO models (`generated_spec`, `generated_models`), `OneSayControlClient`, `OneSayServerClient`, `HttpTransport` / `StdHttpTransport`, `OneSayError`, canonical JSON and Consent SHA-256 (`canonical`), `Idempotency-Key` (`idempotency`), RFC 8628 hardware pairing (`pairing`), and Standard Webhooks HMAC-SHA256 (`webhooks`) |
| `onesay_sdk::rtc` | `OneSayTokenSource`, `LiveKitJoinCredentials`, `OneSayConsentStateMachine`, `OneSayConsentObserver`, `OneSayE2eeKeyPoller`, `fetch_call_end_reason`, `connect_with_token_source`, and `connect_with_token_source_async` |
| `onesay_sdk::crypto` | Pure-`std` RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, constant-time byte comparison, RFC 4648 Base64, buffer zeroization, and RFC 3339 UTC timestamp parsing |

## Requirements

- **Rust 2021 edition (stable `rustc` / `cargo`).** Core compilation and `cargo test --offline` require zero external crates.
- **Production HTTPS transport:** Inject a TLS-backed `HttpTransport` (for example wrapping `reqwest`, `hyper`, or `ureq`) via `OneSayClientConfig::with_transport` for `https://` requests; the built-in `StdHttpTransport` serves loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`) offline.
- **Upstream LiveKit Rust SDK (optional):** Add the unmodified `livekit` crate from [`livekit/rust-sdks`](https://github.com/livekit/rust-sdks) to your application's `Cargo.toml` when connecting to live WebRTC rooms.
- **OneSay account and project.** Defaults to `OneSayEnvironment::production()` (`https://api.onesay.com`). Pass `OneSayEnvironment::custom(url)` to target another regional node; realtime SFU endpoints come dynamically from pre-join admission.

## Installation

Add `onesay-sdk` from GitHub in your application's `Cargo.toml`:

```toml
[dependencies]
onesay-sdk = { git = "https://github.com/OneSay-AI/onesay-rust-sdk.git", tag = "v0.2.0" }
```

When connecting directly to LiveKit WebRTC rooms, also add the unmodified upstream `livekit` crate (and your chosen async runtime / TLS HTTP client) to your application's `Cargo.toml`.

## Quick start

### Guest AI Agent call with unmodified `livekit::Room::connect`

```rust
use std::sync::Arc;
use onesay_sdk::rtc::{connect_with_token_source_async, GuestConfig, OneSayTokenSource, TokenSourceOptions};
use onesay_sdk::OneSayEnvironment;

async fn join_call(
    join_secret: String,
    tls_transport: Arc<dyn onesay_sdk::control::HttpTransport>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = GuestConfig::new(join_secret, "Visitor");
    cfg.environment = OneSayEnvironment::production();
    cfg.transport = tls_transport;

    let token_source = OneSayTokenSource::guest(cfg, TokenSourceOptions::default())?;

    // Connect directly with unmodified upstream livekit::Room::connect (zero wrapper, zero outer timeout).
    // LiveKitJoinCredentials automatically zeroizes participant_token when dropped after connect completes.
    let ((room, mut events), meta) = connect_with_token_source_async(
        &token_source,
        None,
        |creds| async move {
            livekit::Room::connect(
                creds.server_url(),
                creds.participant_token(),
                livekit::RoomOptions::default(),
            )
            .await
        },
    )
    .await?;

    println!("Connected to room {} via {}", meta.room_name, meta.server_url);
    // Process `events` directly with stock livekit::RoomEvent (never tear down inside Reconnecting).
    let _ = (&room, &mut events);

    // Zeroize in-memory seat secrets immediately on hangup.
    token_source.clear_secrets();
    Ok(())
}
```

### Verify inbound Standard Webhooks (HMAC-SHA256)

```rust
use onesay_sdk::control::webhooks::{parse_webhook_event, WebhookVerifyOptions};

let event = parse_webhook_event(
    &request_headers,
    raw_body_bytes,
    &[webhook_signing_secret],
    WebhookVerifyOptions::default(),
)?;
println!("received event {} ({})", event.event_id, event.event_type);
```

### Hardware companion QR pairing (RFC 8628)

```rust
use onesay_sdk::control::generated_models::DevicePairingConfirmRequest;
use onesay_sdk::control::pairing::parse_pairing_qr_url;
use onesay_sdk::{OneSayClientConfig, OneSayControlClient};

let parsed = parse_pairing_qr_url(scanned_url, &[])?;
let client = OneSayControlClient::with_token_provider(
    fetch_short_lived_user_token,
    OneSayClientConfig::new().with_transport(tls_transport),
)?;
let _lookup = client.lookup_device_pairing(&parsed.user_code, None)?;
let _claimed = client.claim_device_pairing(
    &DevicePairingConfirmRequest {
        user_code: parsed.user_code,
        workspace_mode: "personal_default".to_string(),
        project_id: None,
        environment_id: None,
        device_name: None,
        transfer_confirmed: None,
        copy_configuration: None,
    },
    None,
)?;
```

Key notes:

- **Default environment:** `OneSayEnvironment::production()` targets `https://api.onesay.com`. Use `OneSayEnvironment::custom(url)` for another regional node.
- **Credential separation:** Use `OneSayControlClient` with short-lived bearer tokens in public/companion apps (it rejects `osp_*` keys automatically); use `OneSayServerClient` exclusively on trusted backend servers with `osp_*` API keys.
- **Server-authoritative JWT expiry:** The SDK never compares RTC JWT `exp` claims against the local wall clock, avoiding false failures under clock skew.
- **Zero post-join renewal:** After connecting to LiveKit, no Control API renewal or local expiry timer runs.

For a complete walkthrough covering custom TLS `HttpTransport` wiring, backend `OneSayServerClient`, authenticated Room admission, visitor content consent, E2EE key polling, and post-disconnect diagnostics, see the [Quickstart](docs/QUICKSTART.md).

## Examples

| Example | Shows |
| --- | --- |
| [`examples/voice_agent_quickstart.rs`](examples/voice_agent_quickstart.rs) | Zero-dependency offline-runnable quickstart showing `OneSayTokenSource`, transparent `connect_with_token_source` handoff to `livekit::Room::connect`, monotonic `OneSayConsentObserver`, and RFC 8628 `parse_pairing_qr_url` |

## Documentation

- [Quickstart: AI Agent calls, Control API, and webhooks in Rust](docs/QUICKSTART.md)
- [Quickstart example source](examples/voice_agent_quickstart.rs)
- [OneSay Developer Portal & API Reference](https://developers.onesay.com)
- [Changelog](CHANGELOG.md)

## Security

Assume client code, protocols, and any connection material handled on untrusted hosts can be inspected and reproduced. Client-side checks grant no authority; OneSay enforces all authorization, consent, delegation, and quota checks on the server.

Never embed `osp_*` server API keys in public clients, and never log real credentials or raw webhook secrets.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Contact

- SDK questions: `sdk@onesay.com`
- Security reports: `security@onesay.com` (see [SECURITY.md](SECURITY.md))

## License

OneSay's own source code is licensed under the Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Optional third-party crates retain their own licenses (including `livekit/rust-sdks`) and are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
