# Quickstart: OneSay Rust SDK

[English](QUICKSTART.md) | [简体中文](QUICKSTART.zh-CN.md)

This guide walks through configuring `onesay-sdk` for production HTTPS requests, connecting to unmodified upstream LiveKit rooms (`livekit/rust-sdks`), handling monotonic visitor content consent, opting into E2EE media-key polling, verifying Standard Webhooks, and running RFC 8628 hardware pairing.

## 1. Plugging in a production TLS `HttpTransport`

`onesay-sdk` ships with zero external crate dependencies and a pure-`std` bounded HTTP/1.1 loopback transport (`StdHttpTransport`) for local testing. In production applications targeting `https://api.onesay.com` (or any custom HTTPS regional node), implement the two-line `HttpTransport` trait around your preferred TLS client (`reqwest`, `hyper`, or `ureq`) with redirects disabled and bounded reads:

```rust
use onesay_sdk::control::transport::{HttpRequest, HttpResponse, HttpTransport};
use onesay_sdk::control::OneSayError;

pub struct ReqwestTlsTransport {
    client: reqwest::blocking::Client, // configure redirect::Policy::none()
}

impl HttpTransport for ReqwestTlsTransport {
    fn send(&self, req: &HttpRequest) -> Result<HttpResponse, OneSayError> {
        // 1. Apply req.timeout to the HTTP request.
        // 2. Disable redirects (3xx must return without following Location).
        // 3. Enforce req.max_response_bytes via a bounded reader (std::io::Read::take).
        let _ = (&self.client, req);
        unimplemented!("wire reqwest::blocking::Client or hyper here")
    }
}
```

## 2. Environments and regional endpoints

Default to `OneSayEnvironment::production()` (`https://api.onesay.com`), or pass any HTTPS regional endpoint with `OneSayEnvironment::custom(url)`:

```rust
use onesay_sdk::OneSayEnvironment;

let env = match std::env::var("ONESAY_BASE_URL") {
    Ok(url) if !url.trim().is_empty() => OneSayEnvironment::custom(&url)?,
    _ => OneSayEnvironment::production(),
};
```

## 3. Authenticated Room admission (`OneSayServerClient` / `OneSayControlClient`)

Use `OneSayServerClient` exclusively inside trusted backend services for `osp_*` server API keys. Public/companion applications must use `OneSayControlClient` with short-lived bearer tokens.

```rust
use std::sync::Arc;
use onesay_sdk::control::ControlApi;
use onesay_sdk::rtc::{AuthenticatedConfig, OneSayTokenSource, TokenSourceOptions};
use onesay_sdk::{OneSayClientConfig, OneSayEnvironment, OneSayServerClient};

let server_client = Arc::new(OneSayServerClient::with_api_key(
    server_api_key,
    OneSayClientConfig::new()
        .with_environment(OneSayEnvironment::production())
        .with_transport(tls_transport),
)?);

let auth_cfg = AuthenticatedConfig::new(
    server_client as Arc<dyn ControlApi>,
    room_id,
    app_session_id,
);
let token_source = OneSayTokenSource::authenticated(auth_cfg, TokenSourceOptions::default())?;
```

HTTP `202` room preparation responses are polled automatically using `<idempotency_key>:ready-<n>` (pre-checked against the 255-byte ceiling before sleeping).

## 4. Connecting transparently to unmodified `livekit::Room::connect`

Never wrap `livekit::Room` inside a closed struct, never apply an outer `tokio::time::timeout` around `livekit::Room::connect`, and never tear down subscriptions or event handlers on `RoomEvent::Reconnecting`:

```rust
use onesay_sdk::rtc::connect_with_token_source_async;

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
```

> **Async runtime note:** `connect_with_token_source_async` performs the pre-join `token_source.fetch(...)` Control API request synchronously before awaiting `livekit::Room::connect`. In high-concurrency Tokio services, call `tokio::task::spawn_blocking({ let ts = Arc::clone(&token_source); move || ts.fetch(None) }).await??` first and pass the returned `LiveKitJoinCredentials` directly to `livekit::Room::connect(creds.server_url(), creds.participant_token(), RoomOptions::default()).await`.

## 5. Monotonic visitor content consent

Attach `OneSayConsentStateMachine` and `OneSayConsentObserver` to your `livekit::RoomEvent` loop. Every attribute method accepts `&HashMap<String, String>` directly (matching upstream `livekit::RoomEvent::ParticipantAttributesChanged` and `LocalParticipant::attributes()`) as well as `&BTreeMap<String, String>`:

- Call `observer.on_connected(&room.local_participant().attributes())` after `Room::connect` succeeds.
- Call `observer.on_participant_attributes_changed(participant.identity().as_str(), room.local_participant().identity().as_str(), &participant.attributes(), &changed_attributes)` on `RoomEvent::ParticipantAttributesChanged`.
- Call `observer.on_reconnected(&room.local_participant().attributes())` on `RoomEvent::Reconnected`.
- Leave `RoomEvent::Reconnecting` intact (`observer.on_reconnecting()` is a zero-side-effect no-op).
- Call `observer.grant_visitor_consent(Some("v1"), None)` or `observer.withdraw_visitor_consent(None)` to mutate guest consent without exposing `rejoin_secret`.

## 6. Opt-in E2EE media-key polling

For E2EE rooms, implement `MediaKeySink` against upstream `livekit::e2ee::key_provider::KeyProvider` and `FrameCryptor`, configure `LiveKitE2eeKeyProviderProfile::onesay_default()` (`keyring_size = 16`, `ratchet_window_size = 0`, `failure_tolerance = -1`, `shared_key = false`), and start `OneSayE2eeKeyPoller` (15 s default interval). Future epochs are staged before active epochs, temporary key buffers are zeroized immediately after install, and transient HTTP/429 failures retain current keys without dropping the call.

## 7. Post-disconnect diagnostics

After LiveKit emits `RoomEvent::Disconnected`, optionally call `fetch_call_end_reason(&*control_client, &CallEndDiagnosisRequest { device_id: ..., connection_id: ..., room_id: ... })` to inspect OneSay's authoritative `end_reason` (such as `budget_exceeded` or `consent_revoked`). Never poll this while the room is active.

## 8. Running the offline quickstart example and test suite

```bash
RUSTFLAGS="-D warnings" cargo test --offline
cargo run --example voice_agent_quickstart --offline
```

See [`examples/voice_agent_quickstart.rs`](../examples/voice_agent_quickstart.rs) and the [README](../README.md).
