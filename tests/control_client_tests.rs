use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use onesay_sdk::control::client::{
    CallOptions, ControlApi, OneSayClientConfig, OneSayControlClient, OneSayServerClient,
};
use onesay_sdk::control::errors::{
    decode_api_error, is_forbidden_server_api_key, validate_client_bearer_token,
    validate_server_credential, OneSayError,
};
use onesay_sdk::control::generated_models::{
    AgentCallJoinRequest, DeviceAgentCallStartRequest, DevicePairingConfirmRequest,
    RTCConnectionCreateRequest, VisitorConsentRequest, VisitorConsentWithdrawRequest,
    VisitorContentConsentDecisionInput,
};
use onesay_sdk::control::generated_spec::{
    all_error_metadata, all_operations, lookup_contract_protocol, OneSayEnvironment,
    OneSayErrorCode, OneSayOperationId, DELEGATION_ID_HEADER, ERROR_CODE_COUNT,
    IDEMPOTENCY_KEY_HEADER, ONESAY_SPEC_SHA256, OPERATION_COUNT, REGISTRY_DIGEST_HEADER,
    REQUEST_ID_HEADER,
};
use onesay_sdk::control::idempotency::is_valid_idempotency_key;
use onesay_sdk::control::pairing::{
    assert_no_forbidden_pairing_secrets, format_pairing_user_code, normalize_pairing_user_code,
    parse_pairing_qr_url,
};
use onesay_sdk::control::transport::{HttpRequest, HttpResponse, HttpTransport};
use onesay_sdk::control::webhooks::{
    parse_webhook_event, sign_webhook_payload, verify_webhook_headers, verify_webhook_signature,
    verify_webhook_signature_multi, WebhookVerifyOptions, WEBHOOK_ID_HEADER,
    WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER,
};
use onesay_sdk::crypto::base64_encode_std;

struct RecordingTransport {
    recorded: Mutex<Vec<HttpRequest>>,
    responder: Box<dyn Fn(&HttpRequest) -> Result<HttpResponse, OneSayError> + Send + Sync>,
}

impl RecordingTransport {
    fn new<F>(responder: F) -> Self
    where
        F: Fn(&HttpRequest) -> Result<HttpResponse, OneSayError> + Send + Sync + 'static,
    {
        Self {
            recorded: Mutex::new(Vec::new()),
            responder: Box::new(responder),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl HttpTransport for RecordingTransport {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, OneSayError> {
        self.recorded.lock().unwrap().push(request.clone());
        (self.responder)(request)
    }
}

#[test]
fn generated_spec_integrity_and_custom_environment_validation() {
    assert_eq!(ONESAY_SPEC_SHA256.len(), 64);
    assert_eq!(
        OneSayEnvironment::production().base_url(),
        "https://api.onesay.com"
    );
    assert_eq!(all_operations().len(), OPERATION_COUNT);
    assert_eq!(all_error_metadata().len(), ERROR_CODE_COUNT);

    let custom = OneSayEnvironment::custom("HTTPS://REGIONAL.EXAMPLE.INVALID/proxy/v1/")
        .expect("valid custom url");
    assert_eq!(custom.base_url(), "https://regional.example.invalid/proxy");

    let legacy_domain = ["onesay", "io"].join(".");
    for bad in [
        "",
        "   ",
        "http://api.onesay.com",
        "ftp://api.onesay.com",
        "https://user:pass@regional.example.invalid",
        "https://api.onesay.com?x=1",
        "https://api.onesay.com#frag",
        &format!("https://{legacy_domain}"),
        &format!("https://api.{legacy_domain}/v1"),
    ] {
        assert!(
            OneSayEnvironment::custom(bad).is_err(),
            "expected error for custom URL '{bad}'"
        );
    }
}

#[test]
fn control_client_rejects_server_api_keys_at_construction_and_on_provider() {
    let fake_live = ["osp", "live", "demo0123456789abcdef"].join("_");
    let fake_dev = ["osp", "dev", "demo0123456789abcdef"].join("_");
    let fake_generic = format!("{}arbitrary_secret", "osp_");

    let variants = vec![
        fake_live.clone(),
        fake_dev.clone(),
        fake_generic,
        format!("  {fake_live}  "),
        format!("OSP_{}", "live_demo0123456789"),
        format!("Osp_{}", "live_demo0123456789"),
        format!("Bearer {fake_live}"),
        format!("bearer {fake_live}"),
        format!("  Bearer   OSP_{}  ", "dev_demo0123456789"),
        format!("Bearer bearer {fake_live}"),
    ];

    for variant in &variants {
        assert!(
            is_forbidden_server_api_key(variant),
            "expected forbidden for '{variant}'"
        );
        let err = OneSayControlClient::with_bearer_token(variant, OneSayClientConfig::new())
            .err()
            .expect("constructor must reject osp_*");
        assert_eq!(err.error_type, "sdk.forbidden_server_credential");
        assert_eq!(err.code, Some(OneSayErrorCode::TokenInvalid));
    }

    // Internal whitespace in tokens must be rejected for both client and server credentials.
    assert!(validate_client_bearer_token("short lived token").is_err());
    assert!(validate_server_credential("short lived token").is_err());

    // TokenProvider returning osp_* must fail BEFORE any transport call.
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let transport = Arc::new(RecordingTransport::new(move |_| {
        hits_clone.fetch_add(1, Ordering::SeqCst);
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: b"{}".to_vec(),
        })
    }));

    for provider_key in [
        fake_live.clone(),
        format!("  {fake_live}  "),
        format!("Osp_{}", "live_demo0123456789"),
        format!("Bearer {fake_live}"),
        format!("bearer {fake_live}"),
    ] {
        let client = OneSayControlClient::with_token_provider(
            Arc::new(move || Ok(provider_key.clone())),
            OneSayClientConfig::new().with_transport(Arc::clone(&transport) as Arc<dyn HttpTransport>),
        )
        .expect("client init");

        let err = client
            .get_rtc_connection("conn_demo_1", None)
            .expect_err("provider osp_* must be rejected");
        assert_eq!(err.error_type, "sdk.forbidden_server_credential");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[test]
fn server_client_permits_api_key_and_sends_canonical_headers() {
    let fake_server_key = ["osp", "live", "server9876543210"].join("_");
    let transport = Arc::new(RecordingTransport::new(|_| {
        Ok(HttpResponse {
            status: 201,
            headers: vec![(REQUEST_ID_HEADER.to_string(), "req_srv_1".to_string())],
            body: br#"{"data":{"connection_id":"conn_demo_1","room_id":"room_demo_1","participant_id":"part_demo_1","app_session_id":"appsess_demo_1","service_kind":"voice_agent","connection_generation":1,"state":"active","expires_at":"2030-01-01T00:00:00Z","connection_material":{"type":"livekit.v1","server_url":"wss://realtime.onesay.com","access_token":"hdr.payload.sig","expires_at":"2030-01-01T00:00:00Z"},"capabilities":{"audio":true,"data_packets":true,"data_tracks":false,"e2ee":false}}}"#.to_vec(),
        })
    }));

    let server_client = OneSayServerClient::with_api_key(
        &fake_server_key,
        OneSayClientConfig::new()
            .with_transport(Arc::clone(&transport) as Arc<dyn HttpTransport>)
            .with_contract_protocol(6),
    )
    .expect("server client init");

    let resp = server_client
        .create_rtc_connection(
            &RTCConnectionCreateRequest {
                room_id: "room_demo_1".to_string(),
                app_session_id: "appsess_demo_1".to_string(),
                media_encryption: None,
                microphone_source_id: None,
                agent: None,
            },
            Some(&CallOptions::new().with_delegation_id("dlg_demo_1")),
        )
        .expect("create_rtc_connection");

    assert_eq!(resp.status, 201);
    assert_eq!(resp.request_id.as_deref(), Some("req_srv_1"));

    let reqs = transport.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        reqs[0].header("Authorization"),
        Some(format!("Bearer {fake_server_key}").as_str())
    );
    let p6 = lookup_contract_protocol(6).expect("p6");
    assert_eq!(reqs[0].header(REGISTRY_DIGEST_HEADER), Some(p6.digest));
    assert!(is_valid_idempotency_key(
        reqs[0].header(IDEMPOTENCY_KEY_HEADER).unwrap_or("")
    ));
    assert_eq!(reqs[0].header(DELEGATION_ID_HEADER), Some("dlg_demo_1"));
}

#[test]
fn protocol_digest_unserved_v7_anonymous_auth_and_204_invariants() {
    // 1. An unserved protocol version present in generated_spec must be rejected: the
    //    provisional one after the newest served (8 while 5, 6 and 7 are served).
    if let Some(unserved) = (1..=32)
        .filter_map(lookup_contract_protocol)
        .find(|entry| !entry.served)
    {
        assert!(!unserved.served);
        let err_ver = OneSayControlClient::anonymous(
            OneSayClientConfig::new().with_contract_protocol(unserved.version),
        )
        .err()
        .expect("an unserved protocol must be rejected at construction");
        assert_eq!(err_ver.error_type, "sdk.invalid_input");

        let err_dig = OneSayControlClient::anonymous(
            OneSayClientConfig::new().with_registry_digest(unserved.digest),
        )
        .err()
        .expect("an unserved protocol digest must be rejected at construction");
        assert_eq!(err_dig.error_type, "sdk.invalid_input");

        let client = OneSayControlClient::with_bearer_token(
            "user_short_lived_tok",
            OneSayClientConfig::new(),
        )
        .expect("client");
        let err_call = client
            .create_rtc_connection(
                &RTCConnectionCreateRequest {
                    room_id: "room_1".to_string(),
                    app_session_id: "appsess_1".to_string(),
                    media_encryption: None,
                    microphone_source_id: None,
                    agent: None,
                },
                Some(&CallOptions::new().with_registry_digest(unserved.digest)),
            )
            .expect_err("an unserved protocol per-call digest must be rejected");
        assert_eq!(err_call.error_type, "sdk.invalid_input");
    }

    // 2. Anonymous /v1/agent-calls/* NEVER send Authorization even on an authenticated client;
    //    device-principal ops NEVER send OneSay-Registry-Digest; HTTP 204 returns None cleanly.
    let transport = Arc::new(RecordingTransport::new(|req| {
        if req.url.contains("/v1/agent-calls/join") {
            return Ok(HttpResponse {
                status: 201,
                headers: vec![],
                body: format!(
                    r#"{{"data":{{"agent_call_link_id":"acl_1","connection_id":"conn_1","room_id":"room_1","participant_id":"part_1","service_kind":"voice_agent","connection_generation":1,"state":"active","expires_at":"2030-01-01T00:00:00Z","connection_material":{{"type":"livekit.v1","server_url":"wss://realtime.onesay.com","access_token":"aaa.bbb.ccc","expires_at":"2030-01-01T00:00:00Z"}},"capabilities":{{"audio":true,"data_packets":true,"data_tracks":false,"e2ee":false}},"microphone_publication":{{"publication_id":"pub_1","binding_material":{{"type":"livekit.v1","bind_handle":"h","expires_at":"2030-01-01T00:00:00Z"}}}},"rejoin_secret":"{}"}}}}"#,
                    "R".repeat(43)
                )
                .into_bytes(),
            });
        }
        if req.url.contains("/visitor-consent/") {
            return Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: br#"{"data":{"visitor_content_consent_id":"vcc_1","room_id":"room_1","purpose":"content_delivery","state":"granted","consent_epoch":1,"updated_at":"2030-01-01T00:00:00Z"}}"#.to_vec(),
            });
        }
        if req.url.contains("/devices/dev_1/agent-calls") {
            return Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: br#"{"data":[]}"#.to_vec(),
            });
        }
        Ok(HttpResponse {
            status: 204,
            headers: vec![(REQUEST_ID_HEADER.to_string(), "req_204".to_string())],
            body: Vec::new(),
        })
    }));

    let client = OneSayControlClient::with_bearer_token(
        "user_short_lived_tok",
        OneSayClientConfig::new()
            .with_transport(Arc::clone(&transport) as Arc<dyn HttpTransport>)
            .with_contract_protocol(6),
    )
    .expect("client");

    let join_secret = "J".repeat(43);
    let rejoin_secret = "R".repeat(43);

    client
        .join_agent_call(
            &AgentCallJoinRequest {
                join_secret: join_secret.clone(),
                display_name: "Guest".to_string(),
                rejoin_secret: None,
                visitor_content_consent: Some(VisitorContentConsentDecisionInput {
                    decision: "grant".to_string(),
                    notice_version: Some("v1".to_string()),
                }),
            },
            None,
        )
        .expect("join ok");

    client
        .grant_visitor_content_consent(
            &VisitorConsentRequest {
                join_secret: join_secret.clone(),
                rejoin_secret: rejoin_secret.clone(),
                notice_version: Some("v1".to_string()),
            },
            None,
        )
        .expect("grant ok");

    client
        .withdraw_visitor_content_consent(
            &VisitorConsentWithdrawRequest {
                join_secret,
                rejoin_secret,
            },
            None,
        )
        .expect("withdraw ok");

    // Device-principal call must NOT send OneSay-Registry-Digest even though client configured protocol 6.
    client.get_device_agent_call("dev_1", None).expect("dev call ok");
    let dev_explicit_err = client
        .start_device_agent_call(
            "dev_1",
            &DeviceAgentCallStartRequest {
                agent_profile: "call".to_string(),
                source_id: None,
            },
            Some(&CallOptions::new().with_registry_digest(lookup_contract_protocol(6).unwrap().digest)),
        )
        .expect_err("device op must reject explicit registry digest");
    assert_eq!(dev_explicit_err.error_type, "sdk.invalid_input");

    // HTTP 204 No Content decoded cleanly as None.
    let resp_204 = client
        .execute_json(
            OneSayOperationId::GetRtcConnection,
            None,
            &CallOptions::new().with_path_param("connection_id", "conn_204"),
        )
        .expect("204 ok");
    assert_eq!(resp_204.status, 204);
    assert_eq!(resp_204.data, None);
    assert_eq!(resp_204.request_id.as_deref(), Some("req_204"));

    let reqs = transport.requests();
    let p6_digest = lookup_contract_protocol(6).unwrap().digest;
    // First 3 requests are anonymous /v1/agent-calls/* -> ZERO Authorization header, P6 digest attached.
    for anon_req in &reqs[0..3] {
        assert_eq!(anon_req.header("Authorization"), None);
        assert_eq!(anon_req.header(REGISTRY_DIGEST_HEADER), Some(p6_digest));
    }
    // 4th request is device-principal -> has Authorization, ZERO OneSay-Registry-Digest.
    assert!(reqs[3].header("Authorization").is_some());
    assert_eq!(reqs[3].header(REGISTRY_DIGEST_HEADER), None);
}

#[test]
fn hardware_pairing_qr_parser_normalization_and_loopback_secret_guard() {
    assert_eq!(normalize_pairing_user_code("o1l-234").unwrap(), "011234");
    assert_eq!(format_pairing_user_code("a·b—c_d e f").unwrap(), "ABC-DEF");
    assert!(normalize_pairing_user_code("ABCDEU").is_err()); // U forbidden in Crockford Base32
    assert!(normalize_pairing_user_code("ABC12").is_err());

    let parsed_pair =
        parse_pairing_qr_url("https://api.onesay.com/pair/?code=o1l-234", &["api.onesay.com"])
            .expect("valid /pair/");
    assert_eq!(parsed_pair.host, "api.onesay.com");
    assert_eq!(parsed_pair.path, "/pair");
    assert_eq!(parsed_pair.user_code, "011234");
    assert_eq!(parsed_pair.formatted_user_code, "011-234");

    let parsed_cloud =
        parse_pairing_qr_url("http://127.0.0.1:8080/cloud/pair?user_code=AB-CD-EF", &[])
            .expect("loopback /cloud/pair");
    assert_eq!(parsed_cloud.path, "/cloud/pair");
    assert_eq!(parsed_cloud.user_code, "ABCDEF");

    let legacy_domain = ["onesay", "io"].join(".");
    let userinfo_qr = format!("https://{}:{}@api.onesay.com/pair?code=ABCDEF", "user", "pass");
    for bad_qr in [
        "https://api.onesay.com/pair?code=ABCDEF#frag",
        "https://api.onesay.com/pair?code=ABCDEF&user_code=ABCDEF",
        "https://api.onesay.com/pair?code=ABCDEF&code=123456",
        "https://api.onesay.com/pair///?code=ABCDEF",
        "https://api.onesay.com/other?code=ABCDEF",
        "http://api.onesay.com/pair?code=ABCDEF",
        userinfo_qr.as_str(),
        "https://api.onesay.com/pair?code=ABCDEF;extra=1",
        &format!("https://api.{legacy_domain}/pair?code=ABCDEF"),
    ] {
        assert!(
            parse_pairing_qr_url(bad_qr, &[]).is_err(),
            "expected pairing QR rejection for '{bad_qr}'"
        );
    }

    assert!(assert_no_forbidden_pairing_secrets(br#"{"data":{"status":"pending"}}"#).is_ok());
    for forbidden_key in ["device_secret", "device_code", "provisioning_code", "secret_hash"] {
        let payload = format!(r#"{{"data":{{"nested":{{"{forbidden_key}":"leaked"}}}}}}"#);
        let err = assert_no_forbidden_pairing_secrets(payload.as_bytes())
            .expect_err("forbidden secret field must fail");
        assert_eq!(err.error_type, "sdk.pairing_secret_violation");
    }

    // Real loopback TcpListener test for lookup_device_pairing, claim_device_pairing, and list_my_devices.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first_line = String::new();
            let _ = reader.read_line(&mut first_line);
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            if content_len > 0 {
                let mut buf = vec![0u8; content_len];
                let _ = reader.read_exact(&mut buf);
            }
            let body = if first_line.contains("/v1/device-pairings/lookup") {
                r#"{"data":{"session_id":"dps_1","status":"pending","board_family":"esp32s3","hardware_short_id":"hw1","model":"box","ownership_state":"unclaimed","expires_at":"2030-01-01T00:00:00Z","workspaces":[]}}"#
            } else if first_line.contains("/v1/device-pairings/claim") {
                r#"{"data":{"session_id":"dps_1","status":"claimed","device":{"id":"dev_1","project_id":"prj_1","environment_id":"penv_1","application_id":"app_1","name":"Speaker","model":"box","status":"active","firmware_version":"0.1.0","sdk_version":"0.1.0","metadata":{},"created_at":"2030-01-01T00:00:00Z","updated_at":"2030-01-01T00:00:00Z"},"organization_id":"org_1","project_id":"prj_1","environment_id":"penv_1","application_id":"app_1","reused_existing_device":false,"standing_consent_required":false}}"#
            } else {
                r#"{"data":[]}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let env = OneSayEnvironment::custom(&format!("http://127.0.0.1:{port}")).expect("env");
    let client = OneSayControlClient::with_bearer_token(
        "user_companion_tok",
        OneSayClientConfig::new().with_environment(env),
    )
    .expect("client");

    let lookup = client.lookup_device_pairing("o1l-234", None).expect("lookup");
    assert_eq!(lookup.data.session_id, "dps_1");

    let claim = client
        .claim_device_pairing(
            &DevicePairingConfirmRequest {
                user_code: "o1l-234".to_string(),
                workspace_mode: "personal_default".to_string(),
                project_id: None,
                environment_id: None,
                device_name: Some("Speaker".to_string()),
                transfer_confirmed: None,
                copy_configuration: None,
            },
            None,
        )
        .expect("claim");
    assert_eq!(claim.data.status, "claimed");

    let devices = client.list_my_devices(false, None).expect("list_my_devices");
    assert!(devices.data.is_empty());
    server.join().expect("server join");
}

#[test]
fn pairing_start_poll_and_device_token_exchange_typed_methods() {
    use onesay_sdk::control::generated_models::{
        DevicePairingPollRequest, DevicePairingStartRequest,
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first_line = String::new();
            let _ = reader.read_line(&mut first_line);
            let mut content_len = 0usize;
            let mut saw_auth = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                    if k.trim().eq_ignore_ascii_case("authorization") {
                        saw_auth = true;
                    }
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let req_text = String::from_utf8_lossy(&body_buf);
            let synthetic_secret = ["ephemeral", "pairing", "val"].join("_");
            let synthetic_token = ["hdr", "pay", "sig"].join(".");
            let (status, body) = if first_line.starts_with("POST /v1/device-pairings ") {
                assert!(!saw_auth, "createDevicePairingSession must be anonymous");
                assert!(
                    req_text.contains(r#""application_type":"desktop_app""#),
                    "expected desktop_app application_type in request: {req_text}"
                );
                assert!(
                    !req_text.contains("gateway_host"),
                    "desktop_app omits gateway_host: {req_text}"
                );
                (
                    "201 Created",
                    r#"{"data":{"id":"dpair_1","device_code":"dcode_test_123456","user_code":"ABC234","verification_uri":"https://cloud.example.invalid/pair","verification_uri_complete":"https://cloud.example.invalid/pair?code=ABC234","hardware_short_id":"AB12CD","expires_in":600,"interval":5,"expires_at":"2030-01-01T00:10:00Z"}}"#.to_string(),
                )
            } else if first_line.starts_with("POST /v1/device-pairings/poll ") {
                assert!(!saw_auth, "pollDevicePairingSession must be anonymous");
                assert!(req_text.contains(r#""device_code":"dcode_test_123456""#));
                (
                    "200 OK",
                    format!(
                        r#"{{"data":{{"status":"claimed","interval":5,"expires_at":"2030-01-01T00:10:00Z","device_id":"dev_1","device_secret":"{synthetic_secret}","control_api_url":"https://api.example.invalid/v1","environment_id":"penv_1","project_id":"prj_1"}}}}"#
                    ),
                )
            } else {
                assert!(
                    first_line.starts_with("POST /v1/device-access-tokens "),
                    "unexpected request: {first_line}"
                );
                assert!(saw_auth, "exchangeDeviceAccessToken must send device secret bearer");
                assert_eq!(req_text, "{}");
                (
                    "200 OK",
                    format!(
                        r#"{{"data":{{"access_token":"{synthetic_token}","token_type":"Bearer","expires_at":"2030-01-01T00:15:00Z"}}}}"#
                    ),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let env = OneSayEnvironment::custom(&format!("http://127.0.0.1:{port}")).expect("env");
    let anon = OneSayControlClient::anonymous(OneSayClientConfig::new().with_environment(env.clone()))
        .expect("anon client");

    // Empty device_code fails closed before hitting the wire.
    let empty_err = anon
        .poll_device_pairing(
            &DevicePairingPollRequest {
                device_code: "   ".to_string(),
            },
            None,
        )
        .expect_err("empty device_code must fail");
    assert_eq!(empty_err.code, Some(OneSayErrorCode::MessageInvalid));

    let started = anon
        .create_device_pairing(
            &DevicePairingStartRequest {
                hardware_id: "install-uuid-123456".to_string(),
                board_family: "windows".to_string(),
                model: "Workstation".to_string(),
                gateway_host: None,
                firmware_version: None,
                hardware_variant: None,
                application_type: Some("desktop_app".to_string()),
            },
            None,
        )
        .expect("create_device_pairing");
    assert_eq!(started.status, 201);
    assert_eq!(started.data.user_code, "ABC234");

    let polled = anon
        .poll_device_pairing(
            &DevicePairingPollRequest {
                device_code: started.data.device_code.clone(),
            },
            None,
        )
        .expect("poll_device_pairing");
    assert_eq!(polled.data.status, "claimed");
    assert!(polled.data.gateway_host.is_none());
    let secret = polled.data.device_secret.clone().expect("device_secret");

    let device_client = OneSayControlClient::with_bearer_token(
        secret,
        OneSayClientConfig::new().with_environment(env),
    )
    .expect("device client");
    let exchanged = device_client
        .exchange_device_access_token(None)
        .expect("exchange_device_access_token");
    assert_eq!(exchanged.data.token_type, "Bearer");
    assert_eq!(exchanged.data.access_token, ["hdr", "pay", "sig"].join("."));
    server.join().expect("server join");
}

#[test]
fn standard_webhooks_hmac_rotation_replay_and_fail_closed_guards() {
    let secret_primary = format!("whsec_{}", base64_encode_std(b"primary-signing-key-32-bytes!!!!"));
    let secret_next = format!("whsec_{}", base64_encode_std(b"rotated-signing-key-32-bytes!!!!"));
    let payload = br#"{"event_id":"evt_1","event_type":"agent.call.ended","schema_version":"1","idempotency_key":"idem_12345","occurred_at":"2030-01-01T00:00:00Z","environment_id":"penv_1","room_id":"room_1","agent_execution_id":"aex_1","seq":1,"external_ids":{},"data":{"ok":true}}"#;
    let webhook_id = "msg_001";
    let ts: i64 = 1_750_000_000;

    let sig_primary = sign_webhook_payload(&secret_primary, webhook_id, ts, payload).expect("sign");
    let sig_next = sign_webhook_payload(&secret_next, webhook_id, ts, payload).expect("sign next");
    let opts = WebhookVerifyOptions {
        tolerance_secs: 300,
        disable_timestamp_check: false,
        now_unix_secs: Some(ts + 60),
    };

    // Valid single-secret verification.
    assert!(verify_webhook_signature(
        payload,
        webhook_id,
        &ts.to_string(),
        &sig_primary,
        &secret_primary,
        opts
    )
    .is_ok());

    // Multi-secret rotation & multi-signature header.
    let combined_header = format!("v2,ignored {sig_next}");
    assert!(verify_webhook_signature_multi(
        payload,
        webhook_id,
        &ts.to_string(),
        &combined_header,
        &[&secret_primary, &secret_next],
        opts
    )
    .is_ok());

    // Replay window exceeded fails with TokenExpired.
    let stale_err = verify_webhook_signature(
        payload,
        webhook_id,
        &ts.to_string(),
        &sig_primary,
        &secret_primary,
        WebhookVerifyOptions {
            tolerance_secs: 300,
            disable_timestamp_check: false,
            now_unix_secs: Some(ts + 301),
        },
    )
    .expect_err("stale timestamp must fail");
    assert_eq!(stale_err.code, Some(OneSayErrorCode::TokenExpired));

    // Empty timestamp header MUST fail closed (never skip replay check).
    let empty_ts_headers = vec![
        (WEBHOOK_ID_HEADER.to_string(), webhook_id.to_string()),
        (WEBHOOK_TIMESTAMP_HEADER.to_string(), String::new()),
        (WEBHOOK_SIGNATURE_HEADER.to_string(), sig_primary.clone()),
    ];
    assert!(verify_webhook_headers(&empty_ts_headers, payload, &[&secret_primary], opts).is_err());

    // Malformed whsec_ base64 MUST fail closed (NEVER fall back to plaintext!).
    let bad_whsec = "whsec_!!!not_base64!!!";
    assert!(sign_webhook_payload(bad_whsec, webhook_id, ts, payload).is_err());
    assert!(verify_webhook_signature(
        payload,
        webhook_id,
        &ts.to_string(),
        &sig_primary,
        bad_whsec,
        opts
    )
    .is_err());

    // Case-insensitive headers + parse_webhook_event.
    let headers = vec![
        ("Webhook-Id".to_string(), webhook_id.to_string()),
        ("Webhook-Timestamp".to_string(), ts.to_string()),
        ("Webhook-Signature".to_string(), sig_primary),
    ];
    let evt = parse_webhook_event(&headers, payload, &[&secret_primary], opts).expect("parse evt");
    assert_eq!(evt.event_id, "evt_1");
    assert_eq!(evt.event_type, "agent.call.ended");
    assert_eq!(evt.seq, 1);

    // Structured API error decoding (429 / 503 / details.retry_after_ms).
    let decoded = decode_api_error(
        br#"{"error":{"code":"rate_limited","message":"slow down","type":"quota_rate","request_id":"req_e1","retryable":true,"details":{"retry_after_ms":1250}}}"#,
        429,
        None,
        None,
    );
    assert_eq!(decoded.code, Some(OneSayErrorCode::RateLimited));
    assert_eq!(decoded.retry_after_ms, Some(1250));
    assert!(decoded.retryable);
}

#[test]
fn path_parameters_reject_dot_segments_and_control_chars_and_pairing_accepts_bracketed_ipv6_allowlist() {
    // Path parameters reject ".", "..", and ASCII control characters before touching transport.
    let seen_calls = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(RecordingTransport::new({
        let seen_calls = Arc::clone(&seen_calls);
        move |_req| {
            seen_calls.fetch_add(1, Ordering::SeqCst);
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: b"{}".to_vec(),
            })
        }
    }));

    let client = OneSayControlClient::with_bearer_token(
        "user_tok_path_guard",
        OneSayClientConfig::new().with_transport(transport),
    )
    .expect("client init");

    for bad_segment in [".", "..", "conn\na", "conn\ra", "conn\x00a", "conn\x7fa"] {
        let err = client
            .get_rtc_media_keys(bad_segment, None)
            .expect_err("path traversal or control character must be rejected");
        assert_eq!(
            err.error_type, "sdk.invalid_input",
            "expected sdk.invalid_input for '{bad_segment:?}'"
        );
    }
    assert_eq!(
        seen_calls.load(Ordering::SeqCst),
        0,
        "rejected path parameters must never hit HTTP transport"
    );

    // parse_pairing_qr_url matches both bracketed "[::1]" and bare "::1" in allowed_hosts.
    let parsed_bracketed = parse_pairing_qr_url("http://[::1]:8080/pair?code=ABCDEF", &["[::1]"])
        .expect("bracketed IPv6 allowed_hosts entry must match");
    assert_eq!(parsed_bracketed.host, "::1");
    assert_eq!(parsed_bracketed.formatted_user_code, "ABC-DEF");

    let parsed_bare = parse_pairing_qr_url("http://[::1]:8080/pair?code=ABCDEF", &["::1"])
        .expect("unbracketed IPv6 allowed_hosts entry must match");
    assert_eq!(parsed_bare.host, "::1");
}
