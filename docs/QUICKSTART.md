# Quickstart: OneSay Rust SDK

[English](QUICKSTART.md) | [简体中文](QUICKSTART.zh-CN.md)

This guide walks through configuring `onesay-sdk` for production HTTPS requests, connecting to unmodified upstream LiveKit rooms (`livekit/rust-sdks`), handling monotonic visitor content consent, installing E2EE media keys, verifying Standard Webhooks, and running RFC 8628 hardware pairing.

## 1. Built-in HTTPS transport (and optional custom `HttpTransport`)

`onesay-sdk` ships with `StdHttpTransport`, backed by `ureq` (`rustls` + `ring` + `webpki-roots` enabled by default, zero Tokio runtime). It works out of the box against `https://api.onesay.com` (and any custom HTTPS regional node) as well as loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`) for local tests, while enforcing `3xx` redirect refusal, streaming `max_response_bytes` limits, explicit `proxy(None)` isolation, and per-request total timeouts.

If your application requires custom TLS roots, an enterprise proxy, or wants to share an existing `reqwest`/`hyper` client, disable the default `rustls` feature (`onesay-sdk = { ..., default-features = false }`) and inject your own `HttpTransport` via `OneSayClientConfig::with_transport`:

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
    OneSayClientConfig::new().with_environment(OneSayEnvironment::production()),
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

Wire the visitor's two buttons to the observer; `rejoin_secret` stays inside the SDK:

```rust
// The visitor's own press sends one request; a failure is shown and never repeated by code.
let allow_observer = observer.clone();
allow_button.on_press(move || {
    if allow_observer.grant_visitor_consent(Some("v1"), None).is_err() {
        show_message("We couldn't confirm your choice. Please press again.");
    }
});
let withdraw_observer = observer.clone();
withdraw_button.on_press(move || {
    if withdraw_observer.withdraw_visitor_consent(None).is_err() {
        show_message("We couldn't confirm the withdrawal. Please press again.");
    }
});
```

**Only the visitor's own press gives or withdraws Consent.** Call the grant and withdraw methods only in the handler of that press: never at the join, on a reconnect, on a timer or in the background. One press sends one request. When it fails or no answer arrives, say that it is not confirmed and let the visitor press again; code never repeats it, even when the error is marked retryable. Until then, show Consent as unconfirmed, not as declined: the request may already have taken effect. Show Consent as withdrawn only after the request has succeeded.

## 6. E2EE media keys

When the admission reports `capabilities.e2ee`, `OneSayMediaKeyController` installs the connection's media keys into the upstream LiveKit key provider. It reads them once before `Room::connect` and again only when:

- LiveKit delivers a server rotation notice: `RoomEvent::DataReceived` with no sender participant, `DataPacketKind::Reliable`, topic `onesay.e2ee.rotate` and 1 to 512 bytes (`is_server_rotation_notice`). Peer data never triggers a read, and a notice for a generation already installed is ignored.
- The Room reconnects (`RoomEvent::Reconnected`).
- It self-heals after an E2EE failure state (`RoomEvent::E2eeStateChanged`) or a `RoomEvent::TrackSubscribed` from a publisher whose key is not installed.

There is no polling and no local clock check. Reads are single flight; a failed background read retries with one-shot backoff (1, 2, 4, 8 and 16 s), then calls `failed` once. It keeps the installed keys and never disconnects the Room. Receivers are installed before the local sender. Because native LiveKit separates `KeyProvider::set_key` from the sender's active key index, the controller then calls `activate_sender_key_index`; the sender's keys count as installed only after that call succeeds, so a refresh after a failed activation installs and activates them again. Call `on_local_track_published` so a track published later uses that index too.

Implement `MediaKeySink` with the upstream key provider and frame cryptors, and build the provider per participant (`LiveKitE2eeKeyProviderProfile::onesay_default()`: key ring 16, ratchet window 0, failure tolerance -1, no shared key, `KeyDerivationAlgorithm::HKDF`). HKDF with upstream's default ratchet salt derives the same frame keys as the JavaScript, Swift, Go and C++ SDKs; it needs `livekit` `>= 0.7.34`. Pass the options as `RoomOptions::e2ee`, which encrypts media only, like the JavaScript SDK: upstream's non-deprecated `encryption` field also encrypts data packets, which not every OneSay participant can read.

```rust
use std::sync::{Arc, OnceLock};
use livekit::e2ee::key_provider::{KeyDerivationAlgorithm, KeyProvider, KeyProviderOptions};
use livekit::e2ee::{E2eeOptions, EncryptionType};
use livekit::prelude::*;
use livekit::webrtc::native::frame_cryptor::EncryptionState;
use onesay_sdk::control::{ControlApi, OneSayError};
use onesay_sdk::rtc::{MediaKeyControllerConfig, MediaKeySink, OneSayMediaKeyController};

struct LiveKitKeySink {
    key_provider: KeyProvider,
    room: OnceLock<Arc<Room>>,
}

impl MediaKeySink for LiveKitKeySink {
    fn install_media_key(&self, key: &[u8], identity: &str, key_index: u32) -> Result<(), OneSayError> {
        let identity = ParticipantIdentity::from(identity.to_string());
        if self.key_provider.set_key(&identity, key_index as i32, key.to_vec()) {
            Ok(())
        } else {
            Err(OneSayError::invalid_input("LiveKit refused the media key"))
        }
    }

    fn activate_sender_key_index(&self, key_index: u32, identity: &str) -> Result<(), OneSayError> {
        if let Some(room) = self.room.get() {
            for ((owner, _track), cryptor) in room.e2ee_manager().frame_cryptors() {
                if owner.as_str() == identity {
                    cryptor.set_key_index(key_index as i32);
                }
            }
        }
        Ok(())
    }
}

let creds = token_source.fetch(None)?;
let admission = token_source.last_admission().expect("admitted");
let key_provider = KeyProvider::new(KeyProviderOptions {
    key_ring_size: 16,
    ratchet_window_size: 0,
    failure_tolerance: -1,
    key_derivation_algorithm: KeyDerivationAlgorithm::HKDF,
    ..Default::default()
});
let sink = Arc::new(LiveKitKeySink { key_provider: key_provider.clone(), room: OnceLock::new() });
let keys = Arc::new(OneSayMediaKeyController::new(MediaKeyControllerConfig::with_control(
    admission.connection_id,
    admission.room_id,
    admission.connection_generation,
    Arc::clone(&control_client) as Arc<dyn ControlApi>,
    Arc::clone(&sink) as Arc<dyn MediaKeySink>,
))?);
// Blocking Control read before the join; an error fails the join closed.
tokio::task::spawn_blocking({ let keys = Arc::clone(&keys); move || keys.refresh() }).await??;

let mut options = RoomOptions::default();
#[allow(deprecated)] // `e2ee` encrypts media only; `encryption` would also encrypt data packets.
{
    options.e2ee = Some(E2eeOptions { encryption_type: EncryptionType::Gcm, key_provider });
}
let (room, mut events) = Room::connect(creds.server_url(), creds.participant_token(), options).await?;
let room = Arc::new(room);
let _ = sink.room.set(Arc::clone(&room));
room.e2ee_manager().set_enabled(true);
keys.on_local_track_published()?;

while let Some(event) = events.recv().await {
    match event {
        RoomEvent::DataReceived { payload, topic, kind, participant } => keys.on_data_received(
            &payload,
            topic.as_deref(),
            matches!(kind, DataPacketKind::Reliable),
            participant.is_some(),
        ),
        RoomEvent::E2eeStateChanged { participant, state } => {
            if !matches!(state, EncryptionState::New | EncryptionState::Ok | EncryptionState::KeyRatcheted) {
                keys.on_encryption_error(Some(participant.identity().as_str()));
            }
        }
        RoomEvent::TrackSubscribed { participant, .. } => keys.on_track_subscribed(participant.identity().as_str()),
        RoomEvent::LocalTrackPublished { .. } => keys.on_local_track_published()?,
        RoomEvent::Reconnected => keys.on_reconnected(),
        RoomEvent::Disconnected { .. } => {
            keys.dispose();
            break;
        }
        _ => {}
    }
}
```

The event methods never block: background reads run on short-lived one-shot threads (inject `MediaKeyControllerConfig::run_after` to use your own runtime). Key bytes are zeroized after each refresh and never appear in errors.

## 7. Post-disconnect diagnostics

After LiveKit emits `RoomEvent::Disconnected`, optionally call `fetch_call_end_reason(&*control_client, &CallEndDiagnosisRequest { device_id: ..., connection_id: ..., room_id: ... })` to inspect OneSay's authoritative `end_reason` (such as `budget_exceeded` or `consent_revoked`). Never poll this while the room is active.

## 8. Running the offline quickstart example and test suite

```bash
RUSTFLAGS="-D warnings" cargo test --offline
cargo run --example voice_agent_quickstart --offline
```

See [`examples/voice_agent_quickstart.rs`](../examples/voice_agent_quickstart.rs) and the [README](../README.md).
