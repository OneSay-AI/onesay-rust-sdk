//! OneSay Rust SDK quickstart example:
//! - Guest pre-join `OneSayTokenSource` + transparent handoff to unmodified upstream `livekit::Room::connect`
//! - Monotonic `(state, epoch)` `OneSayConsentStateMachine` & `OneSayConsentObserver`
//! - RFC 8628 hardware companion QR pairing (`parse_pairing_qr_url`)
//!
//! Run offline with `cargo run --example voice_agent_quickstart`.
//! Set `ONESAY_BASE_URL` (default `https://api.onesay.com`) and `ONESAY_JOIN_SECRET` to call a live endpoint
//! with an injected TLS `HttpTransport` (such as `reqwest` or `hyper`).

use std::collections::BTreeMap;
use std::sync::Arc;

use onesay_sdk::control::generated_models::VisitorContentConsentState;
use onesay_sdk::control::pairing::parse_pairing_qr_url;
use onesay_sdk::control::transport::{HttpRequest, HttpResponse, HttpTransport};
use onesay_sdk::control::OneSayError;
use onesay_sdk::crypto::base64_encode_url_nopad;
use onesay_sdk::rtc::{
    connect_with_token_source, ConsentSnapshot, GuestConfig, OneSayConsentObserver,
    OneSayConsentStateMachine, OneSayTokenSource, TokenSourceOptions,
};
use onesay_sdk::OneSayEnvironment;

/// Demonstration in-memory transport so this example executes cleanly offline with zero network access.
/// In production applications, plug in a TLS-backed `HttpTransport` (wrapping `reqwest`, `hyper`, or `ureq`).
struct DemoLoopbackTransport;

impl HttpTransport for DemoLoopbackTransport {
    fn send(&self, _request: &HttpRequest) -> Result<HttpResponse, OneSayError> {
        let jwt_header = base64_encode_url_nopad(br#"{"alg":"HS256","typ":"JWT"}"#);
        let jwt_payload = base64_encode_url_nopad(
            br#"{"attributes":{"onesay.consent.content_delivery":"granted","onesay.consent.epoch":"1"}}"#,
        );
        let jwt_sig = base64_encode_url_nopad(b"demo-signature");
        let demo_jwt = format!("{jwt_header}.{jwt_payload}.{jwt_sig}");
        let rejoin_secret = "R".repeat(43);

        let body = format!(
            concat!(
                r#"{{"data":{{"agent_call_link_id":"acl_demo_1","connection_id":"conn_demo_1","#,
                r#""room_id":"room_demo_1","participant_id":"part_demo_1","service_kind":"voice_agent","#,
                r#""connection_generation":1,"state":"active","expires_at":"2030-01-01T00:00:00Z","#,
                r#""connection_material":{{"type":"livekit.v1","server_url":"wss://realtime.onesay.com","#,
                r#""access_token":"{jwt}","expires_at":"2030-01-01T00:00:00Z"}},"#,
                r#""capabilities":{{"audio":true,"data_packets":true,"data_tracks":false,"e2ee":false}},"#,
                r#""microphone_publication":{{"publication_id":"pub_demo_1","binding_material":"#,
                r#"{{"type":"livekit.v1","bind_handle":"mic","expires_at":"2030-01-01T00:00:00Z"}}}},"#,
                r#""rejoin_secret":"{rejoin}","content_consent_state":"granted","content_consent_epoch":1}}}}"#,
            ),
            jwt = demo_jwt,
            rejoin = rejoin_secret,
        );

        Ok(HttpResponse {
            status: 201,
            headers: vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-OneSay-Request-ID".to_string(), "req_demo_quickstart".to_string()),
            ],
            body: body.into_bytes(),
        })
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Configure OneSay environment (defaults to https://api.onesay.com; override via ONESAY_BASE_URL).
    let environment = match std::env::var("ONESAY_BASE_URL") {
        Ok(raw) if !raw.trim().is_empty() => OneSayEnvironment::custom(&raw)?,
        _ => OneSayEnvironment::production(),
    };

    // 2. Create a Mode A guest OneSayTokenSource (in production, supply a TLS HttpTransport).
    let join_secret = std::env::var("ONESAY_JOIN_SECRET").unwrap_or_else(|_| "J".repeat(43));
    let mut guest_cfg = GuestConfig::new(join_secret, "OneSay Rust Quickstart");
    guest_cfg.environment = environment;
    guest_cfg.transport = Arc::new(DemoLoopbackTransport);
    let token_source = Arc::new(OneSayTokenSource::guest(
        guest_cfg,
        TokenSourceOptions::default(),
    )?);

    // 3. Attach monotonic (state, epoch) Consent state machine & non-intrusive observer.
    let consent_sm = Arc::new(OneSayConsentStateMachine::new(None));
    let sub_id = consent_sm.subscribe(true, |snap: ConsentSnapshot| {
        println!(
            "Visitor consent updated: state={} epoch={}",
            snap.state.wire_value(),
            snap.epoch
        );
    });
    let observer = OneSayConsentObserver::new(Arc::clone(&consent_sm), Some(Arc::clone(&token_source)));

    // 4. Fetch pre-join credentials and hand them transparently to unmodified upstream LiveKit.
    //    With the `livekit` crate (https://github.com/livekit/rust-sdks) in an async Tokio app, call:
    //
    //    let ((room, mut events), meta) = onesay_sdk::connect_with_token_source_async(
    //        &token_source,
    //        None,
    //        |creds| async move {
    //            livekit::Room::connect(
    //                creds.server_url(),
    //                creds.participant_token(),
    //                livekit::RoomOptions::default(),
    //            )
    //            .await
    //        },
    //    )
    //    .await?;
    let (connected_room_name, meta) = connect_with_token_source(
        &token_source,
        None,
        |server_url, participant_token| -> Result<String, std::io::Error> {
            assert!(server_url.starts_with("wss://"));
            assert_eq!(participant_token.split('.').count(), 3);
            Ok("room_demo_1".to_string())
        },
    )?;

    if let Some(admission) = token_source.last_admission() {
        if let Some(snap) = admission.consent {
            consent_sm.apply(snap);
        }
    }

    // Simulate a LiveKit ParticipantAttributesChanged event advancing consent to withdrawn (epoch 2).
    let mut local_attrs = BTreeMap::new();
    local_attrs.insert(
        "onesay.consent.content_delivery".to_string(),
        VisitorContentConsentState::Withdrawn.wire_value().to_string(),
    );
    local_attrs.insert("onesay.consent.epoch".to_string(), "2".to_string());
    observer.on_participant_attributes_changed(
        "part_demo_1",
        "part_demo_1",
        &BTreeMap::new(),
        &local_attrs,
    );

    println!(
        "Connected room={} (server_url={}, participant={}, consent={}@{})",
        connected_room_name,
        meta.server_url,
        meta.participant_name,
        consent_sm.effective_state().wire_value(),
        consent_sm.effective_epoch()
    );

    // 5. Parse an RFC 8628 hardware companion QR URL (Crockford Base32 lookalike normalization).
    let parsed_qr = parse_pairing_qr_url("https://api.onesay.com/pair?code=o1l-234", &[])?;
    println!(
        "Parsed hardware pairing QR: host={} path={} code={}",
        parsed_qr.host, parsed_qr.path, parsed_qr.formatted_user_code
    );

    // 6. Clean up in-memory secrets immediately on hangup.
    consent_sm.unsubscribe(sub_id);
    token_source.clear_secrets();
    Ok(())
}
