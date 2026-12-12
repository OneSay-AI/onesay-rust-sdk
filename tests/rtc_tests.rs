use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use onesay_sdk::control::client::{
    CallOptions, ControlApi, DeviceAgentCallStartResult, OneSayControlClient,
    OneSayServerClient, RtcConnectionCreateResult, TypedResponse,
};
use onesay_sdk::control::errors::OneSayError;
use onesay_sdk::control::generated_models::{
    AgentCallJoinRequest, AgentCallJoinResource, DeviceAgentCallStartRequest, DeviceAgentCallState,
    RTCConnectionAdmissionResource, RTCConnectionCapabilities, RTCConnectionCreateRequest,
    RTCConnectionMaterial, RTCConnectionResource, RTCMediaKeyEntry, RTCMediaKeyReceiver,
    RTCMediaKeySender, RTCMediaKeysResource, RTCRoomPreparationAcceptedResource,
    VisitorConsentRequest, VisitorConsentWithdrawRequest, VisitorContentConsentDecisionInput,
    VisitorContentConsentResource, VisitorContentConsentState,
};
use onesay_sdk::control::generated_spec::{
    OneSayEnvironment, OneSayErrorCode, IDEMPOTENCY_KEY_HEADER, REGISTRY_DIGEST_HEADER,
};
use onesay_sdk::control::transport::{HttpRequest, HttpResponse, HttpTransport, StdHttpTransport};
use onesay_sdk::crypto::{
    base64_encode_std, base64_encode_url_nopad, hkdf_sha256, parse_rfc3339_utc,
};
use onesay_sdk::rtc::{
    connect_with_token_source, connect_with_token_source_async, fetch_call_end_reason,
    parse_consent_from_attributes, AuthenticatedConfig, CallEndDiagnosisRequest, ConnectError,
    ConsentSnapshot, DeviceConfig, E2eeKeyPollErrorEvent, E2eeKeyPollerConfig, GuestConfig,
    LiveKitE2eeKeyProviderProfile, MediaKeySink, OneSayConsentObserver, OneSayConsentStateMachine,
    OneSayE2eeKeyPoller, OneSayTokenSource, TokenSourceOptions, CONSENT_ATTR_CONTENT_DELIVERY,
    CONSENT_ATTR_EPOCH,
};

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn all_public_runtime_types_are_send_and_sync() {
    assert_send_sync::<StdHttpTransport>();
    assert_send_sync::<OneSayControlClient>();
    assert_send_sync::<OneSayServerClient>();
    assert_send_sync::<OneSayTokenSource>();
    assert_send_sync::<OneSayConsentStateMachine>();
    assert_send_sync::<OneSayConsentObserver>();
    assert_send_sync::<OneSayE2eeKeyPoller>();
}

fn build_demo_jwt(payload_json: &str) -> String {
    let header = base64_encode_url_nopad(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = base64_encode_url_nopad(payload_json.as_bytes());
    let sig = base64_encode_url_nopad(b"unsigned-test-sig");
    format!("{header}.{payload}.{sig}")
}

/// Minimal zero-dependency single-poll executor for testing `connect_with_token_source_async`.
fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
    struct NoopWake;
    impl std::task::Wake for NoopWake {
        fn wake(self: Arc<Self>) {}
    }
    let mut boxed = Box::pin(fut);
    let waker = Waker::from(Arc::new(NoopWake));
    let mut cx = Context::from_waker(&waker);
    match Pin::as_mut(&mut boxed).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected immediately ready future in unit test"),
    }
}

#[test]
fn guest_token_source_loopback_rejoin_rotation_consent_and_clear_secrets_race() {
    let join_secret = "J".repeat(43);
    let rejoin_first = "A".repeat(43);
    let rejoin_second = "B".repeat(43);

    // 1. Real loopback TcpListener verifying zero Authorization, retry consent preservation,
    //    rejoin_secret rotation, and visitor consent grant/withdraw.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let captured_requests = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
    let cap_clone = Arc::clone(&captured_requests);
    let r_first = rejoin_first.clone();
    let r_second = rejoin_second.clone();

    let server = thread::spawn(move || {
        // Expect 4 calls:
        // 0: first join -> transient 503 (so next retry MUST still include initial visitor_content_consent!)
        // 1: second join -> 201 with rejoin_first and past JWT exp (never validates JWT exp against local wall clock)
        // 2: third join -> 201 with rejoin_second (must omit initial consent and send rejoin_first)
        // 3: withdraw consent -> 200 epoch 2 withdrawn
        for step in 0..4 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let mut auth_header = String::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("authorization") {
                        auth_header = v.trim().to_string();
                    } else if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_bytes);
            }
            let body_text = String::from_utf8(body_bytes).unwrap_or_default();
            cap_clone
                .lock()
                .unwrap()
                .push((req_line.trim().to_string(), auth_header, body_text));

            let (status_line, resp_body) = match step {
                0 => (
                    "HTTP/1.1 503 Service Unavailable",
                    r#"{"error":{"code":"service_unavailable","message":"busy","type":"resource","request_id":"req_retry","retryable":true}}"#.to_string(),
                ),
                1 => {
                    // JWT with past exp=1 (1970) proving zero local wall-clock exp rejection!
                    let past_jwt = build_demo_jwt(
                        r#"{"exp":1,"attributes":{"onesay.consent.content_delivery":"granted","onesay.consent.epoch":"1"}}"#,
                    );
                    (
                        "HTTP/1.1 201 Created",
                        format!(
                            r#"{{"data":{{"agent_call_link_id":"acl_g1","connection_id":"conn_g1","room_id":"room_g1","participant_id":"part_g1","service_kind":"voice_agent","connection_generation":1,"state":"active","expires_at":"1970-01-01T00:00:01Z","connection_material":{{"type":"livekit.v1","server_url":"wss://realtime.onesay.com","access_token":"{past_jwt}","expires_at":"1970-01-01T00:00:01Z"}},"capabilities":{{"audio":true,"data_packets":true,"data_tracks":false,"e2ee":false}},"microphone_publication":{{"publication_id":"pub_g1","binding_material":{{"type":"livekit.v1","bind_handle":"h","expires_at":"1970-01-01T00:00:01Z"}}}},"rejoin_secret":"{r_first}","content_consent_state":"granted","content_consent_epoch":1}}}}"#
                        ),
                    )
                }
                2 => {
                    let second_jwt = build_demo_jwt(r#"{"exp":1}"#);
                    (
                        "HTTP/1.1 201 Created",
                        format!(
                            r#"{{"data":{{"agent_call_link_id":"acl_g1","connection_id":"conn_g2","room_id":"room_g1","participant_id":"part_g1","service_kind":"voice_agent","connection_generation":2,"state":"active","expires_at":"2030-01-01T00:00:00Z","connection_material":{{"type":"livekit.v1","server_url":"wss://realtime.onesay.com","access_token":"{second_jwt}","expires_at":"2030-01-01T00:00:00Z"}},"capabilities":{{"audio":true,"data_packets":true,"data_tracks":false,"e2ee":false}},"microphone_publication":{{"publication_id":"pub_g2","binding_material":{{"type":"livekit.v1","bind_handle":"h","expires_at":"2030-01-01T00:00:00Z"}}}},"rejoin_secret":"{r_second}","content_consent_state":"granted","content_consent_epoch":1}}}}"#
                        ),
                    )
                }
                _ => (
                    "HTTP/1.1 200 OK",
                    r#"{"data":{"visitor_content_consent_id":"vcc_1","room_id":"room_g1","purpose":"content_delivery","state":"withdrawn","consent_epoch":2,"updated_at":"2030-01-01T00:00:00Z"}}"#.to_string(),
                ),
            };
            let raw = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(raw.as_bytes());
        }
    });

    let mut cfg = GuestConfig::new(join_secret.clone(), "Visitor One");
    cfg.environment = OneSayEnvironment::custom(&format!("http://127.0.0.1:{port}")).expect("env");
    cfg.visitor_content_consent = Some(VisitorContentConsentDecisionInput {
        decision: "grant".to_string(),
        notice_version: Some("v1".to_string()),
    });
    let ts = Arc::new(OneSayTokenSource::guest(cfg, TokenSourceOptions::default()).expect("ts"));

    // First attempt hits transient 503.
    let err_first = ts.fetch(None).expect_err("transient 503");
    assert_eq!(err_first.status, Some(503));
    assert!(!ts.has_cached_rejoin_secret());

    // Retry succeeds even with past exp=1 JWT and caches rejoin_first.
    let creds1 = ts.fetch(None).expect("second attempt ok");
    assert_eq!(creds1.server_url(), "wss://realtime.onesay.com");
    assert_eq!(creds1.room_name(), "room_g1");
    assert!(ts.has_cached_rejoin_secret());

    // Rejoin call sends rejoin_first, omits initial visitor_content_consent, rotates to rejoin_second.
    let creds2 = ts.fetch(Some("Visitor Renamed")).expect("rejoin ok");
    assert_eq!(creds2.participant_name(), "Visitor Renamed");
    drop(creds1);
    drop(creds2);

    // Withdraw consent uses rotated rejoin_second and updates last_admission monotonically.
    let consent_sm = Arc::new(OneSayConsentStateMachine::new(
        ts.last_admission().and_then(|a| a.consent),
    ));
    let observer = OneSayConsentObserver::new(Arc::clone(&consent_sm), Some(Arc::clone(&ts)));
    let withdrawn = observer.withdraw_visitor_consent(None).expect("withdraw");
    assert_eq!(withdrawn.state, VisitorContentConsentState::Withdrawn);
    assert_eq!(withdrawn.consent_epoch, 2);
    assert_eq!(consent_sm.effective_state(), VisitorContentConsentState::Withdrawn);
    assert_eq!(consent_sm.effective_epoch(), 2);

    server.join().expect("server join");

    let recorded = captured_requests.lock().unwrap();
    assert_eq!(recorded.len(), 4);
    for (_, auth, _) in recorded.iter() {
        assert!(auth.is_empty(), "anonymous endpoints must NEVER send Authorization");
    }
    // Step 1 (retry after 503) STILL contains initial visitor_content_consent.
    assert!(recorded[1].2.contains("\"visitor_content_consent\""));
    // Step 2 (rejoin) contains rejoin_first and omits visitor_content_consent.
    assert!(recorded[2].2.contains(&rejoin_first));
    assert!(!recorded[2].2.contains("\"visitor_content_consent\""));
    // Step 3 (withdraw) uses rotated rejoin_second.
    assert!(recorded[3].2.contains(&rejoin_second));

    // 2. Concurrent clear_secrets() while fetch is in-flight prevents late response write-back!
    struct BlockingTransport {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
    }
    impl HttpTransport for BlockingTransport {
        fn send(&self, _req: &HttpRequest) -> Result<HttpResponse, OneSayError> {
            self.entered.wait();
            self.release.wait();
            let jwt = build_demo_jwt(r#"{"sub":"late"}"#);
            let late_rejoin = "Z".repeat(43);
            Ok(HttpResponse {
                status: 201,
                headers: vec![],
                body: format!(
                    r#"{{"data":{{"agent_call_link_id":"acl_late","connection_id":"conn_late","room_id":"room_late","participant_id":"part_late","service_kind":"voice_agent","connection_generation":1,"state":"active","expires_at":"2030-01-01T00:00:00Z","connection_material":{{"type":"livekit.v1","server_url":"wss://realtime.onesay.com","access_token":"{jwt}","expires_at":"2030-01-01T00:00:00Z"}},"capabilities":{{"audio":true,"data_packets":true,"data_tracks":false,"e2ee":false}},"microphone_publication":{{"publication_id":"pub_late","binding_material":{{"type":"livekit.v1","bind_handle":"h","expires_at":"2030-01-01T00:00:00Z"}}}},"rejoin_secret":"{late_rejoin}"}}}}"#
                )
                .into_bytes(),
            })
        }
    }

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let mut race_cfg = GuestConfig::new(join_secret, "Race Guest");
    race_cfg.transport = Arc::new(BlockingTransport {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let race_ts =
        Arc::new(OneSayTokenSource::guest(race_cfg, TokenSourceOptions::default()).expect("race"));
    let race_ts_bg = Arc::clone(&race_ts);
    let fetch_thread = thread::spawn(move || race_ts_bg.fetch(None));

    entered.wait();
    race_ts.clear_secrets();
    release.wait();

    let race_res = fetch_thread.join().expect("fetch thread");
    let race_err = race_res.expect_err("late response after clear_secrets must be cancelled");
    assert_eq!(race_err.error_type, "sdk.request_cancelled");
    assert!(race_ts.is_cleared());
    assert!(!race_ts.has_cached_rejoin_secret());
    assert!(race_ts.last_admission().is_none());
}

struct MockControlApi {
    create_keys: Mutex<Vec<String>>,
    create_responses: Mutex<Vec<RtcConnectionCreateResult>>,
    device_states: Mutex<Vec<DeviceAgentCallState>>,
    connection_resource: Mutex<Option<RTCConnectionResource>>,
}

impl ControlApi for MockControlApi {
    fn create_rtc_connection(
        &self,
        _request: &RTCConnectionCreateRequest,
        options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RtcConnectionCreateResult>, OneSayError> {
        if let Some(key) = options.and_then(|o| o.idempotency_key.clone()) {
            self.create_keys.lock().unwrap().push(key);
        }
        let next = self.create_responses.lock().unwrap().remove(0);
        let status = match &next {
            RtcConnectionCreateResult::Preparing(_) => 202,
            RtcConnectionCreateResult::Admitted(_) => 201,
        };
        Ok(TypedResponse {
            data: next,
            status,
            request_id: Some("req_mock_rtc".to_string()),
            headers: vec![],
        })
    }

    fn get_rtc_connection(
        &self,
        _connection_id: &str,
        _options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCConnectionResource>, OneSayError> {
        let res = self
            .connection_resource
            .lock()
            .unwrap()
            .clone()
            .expect("mock connection");
        Ok(TypedResponse {
            data: res,
            status: 200,
            request_id: None,
            headers: vec![],
        })
    }

    fn get_rtc_media_keys(
        &self,
        _connection_id: &str,
        _options: Option<&CallOptions>,
    ) -> Result<TypedResponse<RTCMediaKeysResource>, OneSayError> {
        Err(OneSayError::invalid_input("unused in mock"))
    }

    fn start_device_agent_call(
        &self,
        _device_id: &str,
        _request: &DeviceAgentCallStartRequest,
        _options: Option<&CallOptions>,
    ) -> Result<TypedResponse<DeviceAgentCallStartResult>, OneSayError> {
        Err(OneSayError::invalid_input("unused in mock"))
    }

    fn get_device_agent_call(
        &self,
        _device_id: &str,
        _options: Option<&CallOptions>,
    ) -> Result<TypedResponse<Vec<DeviceAgentCallState>>, OneSayError> {
        Ok(TypedResponse {
            data: self.device_states.lock().unwrap().clone(),
            status: 200,
            request_id: None,
            headers: vec![],
        })
    }

    fn join_agent_call(
        &self,
        _request: &AgentCallJoinRequest,
        _options: Option<&CallOptions>,
    ) -> Result<TypedResponse<AgentCallJoinResource>, OneSayError> {
        Err(OneSayError::invalid_input("unused in mock"))
    }

    fn grant_visitor_content_consent(
        &self,
        _request: &VisitorConsentRequest,
        _options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        Err(OneSayError::invalid_input("unused in mock"))
    }

    fn withdraw_visitor_content_consent(
        &self,
        _request: &VisitorConsentWithdrawRequest,
        _options: Option<&CallOptions>,
    ) -> Result<TypedResponse<VisitorContentConsentResource>, OneSayError> {
        Err(OneSayError::invalid_input("unused in mock"))
    }
}

fn admitted_resource(room_id: &str, app_session_id: &str) -> RTCConnectionAdmissionResource {
    RTCConnectionAdmissionResource {
        connection_id: "conn_auth_1".to_string(),
        room_id: room_id.to_string(),
        participant_id: "part_auth_1".to_string(),
        app_session_id: app_session_id.to_string(),
        service_kind: "voice_agent".to_string(),
        connection_generation: 1,
        state: "active".to_string(),
        expires_at: "2030-01-01T00:00:00Z".to_string(),
        revoked_at: None,
        connection_material: RTCConnectionMaterial {
            type_: "livekit.v1".to_string(),
            server_url: "wss://realtime.onesay.com".to_string(),
            access_token: build_demo_jwt(r#"{"sub":"auth"}"#),
            expires_at: "2030-01-01T00:00:00Z".to_string(),
        },
        capabilities: RTCConnectionCapabilities {
            audio: true,
            data_packets: true,
            data_tracks: false,
            e2ee: false,
        },
        microphone_publication: None,
        agent_execution_id: None,
    }
}

#[test]
fn authenticated_202_polling_255_byte_precheck_delegated_guard_and_device_mode() {
    // 1. Authenticated Mode B HTTP 202 -> :ready-1 -> :ready-2 -> 201 admitted.
    let mock_api = Arc::new(MockControlApi {
        create_keys: Mutex::new(Vec::new()),
        create_responses: Mutex::new(vec![
            RtcConnectionCreateResult::Preparing(RTCRoomPreparationAcceptedResource {
                room_id: "room_b1".to_string(),
                state: "preparing".to_string(),
                retry_after_ms: 250,
            }),
            RtcConnectionCreateResult::Preparing(RTCRoomPreparationAcceptedResource {
                room_id: "room_b1".to_string(),
                state: "preparing".to_string(),
                retry_after_ms: 99_999, // must clamp to 5000ms
            }),
            RtcConnectionCreateResult::Admitted(Box::new(admitted_resource("room_b1", "appsess_b1"))),
        ]),
        device_states: Mutex::new(Vec::new()),
        connection_resource: Mutex::new(None),
    });

    let sleeps = Arc::new(Mutex::new(Vec::<Duration>::new()));
    let sleeps_clone = Arc::clone(&sleeps);
    let mut auth_cfg = AuthenticatedConfig::new(
        Arc::clone(&mock_api) as Arc<dyn ControlApi>,
        "room_b1",
        "appsess_b1",
    );
    auth_cfg.idempotency_key = Some("idem-base-key".to_string());
    let ts = OneSayTokenSource::authenticated(
        auth_cfg,
        TokenSourceOptions {
            sleep_fn: Some(Arc::new(move |d, _flag| {
                sleeps_clone.lock().unwrap().push(d);
                true
            })),
            ..TokenSourceOptions::default()
        },
    )
    .expect("auth ts");

    let creds = ts.fetch(None).expect("auth fetch ok");
    assert_eq!(creds.room_name(), "room_b1");
    assert_eq!(
        *mock_api.create_keys.lock().unwrap(),
        vec!["idem-base-key", "idem-base-key:ready-1", "idem-base-key:ready-2"]
    );
    assert_eq!(
        *sleeps.lock().unwrap(),
        vec![Duration::from_millis(250), Duration::from_millis(5000)]
    );

    // 2. 255-byte overflow pre-checked BEFORE sleeping (0 sleeps!).
    let sleep_count = Arc::new(AtomicUsize::new(0));
    let sc_clone = Arc::clone(&sleep_count);
    let mock_overflow = Arc::new(MockControlApi {
        create_keys: Mutex::new(Vec::new()),
        create_responses: Mutex::new(vec![RtcConnectionCreateResult::Preparing(
            RTCRoomPreparationAcceptedResource {
                room_id: "room_b2".to_string(),
                state: "preparing".to_string(),
                retry_after_ms: 1000,
            },
        )]),
        device_states: Mutex::new(Vec::new()),
        connection_resource: Mutex::new(None),
    });
    let mut over_cfg = AuthenticatedConfig::new(
        mock_overflow as Arc<dyn ControlApi>,
        "room_b2",
        "appsess_b2",
    );
    over_cfg.idempotency_key = Some("k".repeat(252)); // 252 + ":ready-1" (8) = 260 > 255!
    let ts_over = OneSayTokenSource::authenticated(
        over_cfg,
        TokenSourceOptions {
            sleep_fn: Some(Arc::new(move |_, _| {
                sc_clone.fetch_add(1, Ordering::SeqCst);
                true
            })),
            ..TokenSourceOptions::default()
        },
    )
    .expect("over ts");
    let over_err = ts_over.fetch(None).expect_err("255-byte overflow must fail");
    assert_eq!(over_err.error_type, "sdk.rtc_room_preparing");
    assert!(over_err.retryable);
    assert_eq!(sleep_count.load(Ordering::SeqCst), 0);

    // 3. Delegated mode requires explicit idempotency_key and refuses auto-retry on 202.
    let mock_del = Arc::new(MockControlApi {
        create_keys: Mutex::new(Vec::new()),
        create_responses: Mutex::new(vec![RtcConnectionCreateResult::Preparing(
            RTCRoomPreparationAcceptedResource {
                room_id: "room_del".to_string(),
                state: "preparing".to_string(),
                retry_after_ms: 500,
            },
        )]),
        device_states: Mutex::new(Vec::new()),
        connection_resource: Mutex::new(None),
    });
    let mut del_no_key = AuthenticatedConfig::new(
        Arc::clone(&mock_del) as Arc<dyn ControlApi>,
        "room_del",
        "appsess_del",
    );
    del_no_key.delegation_id = Some("dlg_1".to_string());
    let ts_del_no_key =
        OneSayTokenSource::authenticated(del_no_key, TokenSourceOptions::default()).unwrap();
    assert!(ts_del_no_key.fetch(None).is_err());

    let mut del_with_key = AuthenticatedConfig::new(
        mock_del as Arc<dyn ControlApi>,
        "room_del",
        "appsess_del",
    );
    del_with_key.delegation_id = Some("dlg_1".to_string());
    del_with_key.idempotency_key = Some("consent-bound-key-1".to_string());
    let ts_del =
        OneSayTokenSource::authenticated(del_with_key, TokenSourceOptions::default()).unwrap();
    let del_err = ts_del.fetch(None).expect_err("delegated 202 must not auto-retry");
    assert_eq!(del_err.error_type, "sdk.rtc_room_preparing");

    // 4. Mode C Device: zero OneSay-Registry-Digest + HTTP 202 -> 201 retry.
    let seen_digests = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_keys = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let call_num = Arc::new(AtomicUsize::new(0));
    struct DevTransport {
        seen_digests: Arc<Mutex<Vec<Option<String>>>>,
        seen_keys: Arc<Mutex<Vec<Option<String>>>>,
        call_num: Arc<AtomicUsize>,
    }
    impl HttpTransport for DevTransport {
        fn send(&self, req: &HttpRequest) -> Result<HttpResponse, OneSayError> {
            self.seen_digests
                .lock()
                .unwrap()
                .push(req.header(REGISTRY_DIGEST_HEADER).map(str::to_string));
            self.seen_keys
                .lock()
                .unwrap()
                .push(req.header(IDEMPOTENCY_KEY_HEADER).map(str::to_string));
            let n = self.call_num.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(HttpResponse {
                    status: 202,
                    headers: vec![],
                    body: br#"{"data":{"room_id":"room_dev_1","state":"preparing","retry_after_ms":100}}"#.to_vec(),
                })
            } else {
                let jwt = build_demo_jwt(r#"{"sub":"dev"}"#);
                Ok(HttpResponse {
                    status: 201,
                    headers: vec![],
                    body: format!(
                        r#"{{"data":{{"room_id":"room_dev_1","app_session_id":"appsess_dev_1","connection":{{"connection_id":"conn_dev_1","room_id":"room_dev_1","participant_id":"part_dev_1","app_session_id":"appsess_dev_1","service_kind":"voice_agent","connection_generation":1,"state":"active","expires_at":"2030-01-01T00:00:00Z","connection_material":{{"type":"livekit.v1","server_url":"wss://realtime.onesay.com","access_token":"{jwt}","expires_at":"2030-01-01T00:00:00Z"}},"capabilities":{{"audio":true,"data_packets":true,"data_tracks":false,"e2ee":false}}}},"publication":{{"publication_id":"pub_dev_1","signal_id":"sig_1","room_id":"room_dev_1","participant_id":"part_dev_1","source_id":"src_1","connection_id":"conn_dev_1","connection_generation":1,"publication_generation":1,"profile":"audio.pcm","media_direction":"sendonly","desired_state":"active","state":"active","authority_expires_at":"2030-01-01T00:00:00Z","binding_material":{{"type":"livekit.v1","bind_handle":"h","expires_at":"2030-01-01T00:00:00Z"}}}}}}}}"#
                    )
                    .into_bytes(),
                })
            }
        }
    }

    let mut dev_cfg = DeviceConfig::new("dev_demo_1", Arc::new(|| Ok("dev_bearer_tok".to_string())));
    dev_cfg.idempotency_key = Some("dev-call-key".to_string());
    dev_cfg.transport = Arc::new(DevTransport {
        seen_digests: Arc::clone(&seen_digests),
        seen_keys: Arc::clone(&seen_keys),
        call_num,
    });
    let dev_ts = OneSayTokenSource::device(
        dev_cfg,
        TokenSourceOptions {
            sleep_fn: Some(Arc::new(|_, _| true)),
            ..TokenSourceOptions::default()
        },
    )
    .expect("dev ts");
    let dev_creds = dev_ts.fetch(None).expect("dev fetch ok");
    assert_eq!(dev_creds.room_name(), "room_dev_1");
    assert_eq!(*seen_digests.lock().unwrap(), vec![None, None]);
    assert_eq!(
        *seen_keys.lock().unwrap(),
        vec![
            Some("dev-call-key".to_string()),
            Some("dev-call-key:ready-1".to_string())
        ]
    );
}

#[test]
fn consent_state_machine_observer_and_empty_identity_guard() {
    let sm = Arc::new(OneSayConsentStateMachine::new(None));
    let events = Arc::new(Mutex::new(Vec::<ConsentSnapshot>::new()));
    let events_clone = Arc::clone(&events);
    let sub_id = sm.subscribe(true, move |snap| {
        events_clone.lock().unwrap().push(snap);
    });

    assert_eq!(sm.effective_state(), VisitorContentConsentState::Denied);
    assert_eq!(sm.effective_epoch(), 0);

    let obs = OneSayConsentObserver::new(Arc::clone(&sm), None);

    // Connected synchronizes initial epoch 2 granted.
    let mut initial_attrs = BTreeMap::new();
    initial_attrs.insert(CONSENT_ATTR_CONTENT_DELIVERY.to_string(), "granted".to_string());
    initial_attrs.insert(CONSENT_ATTR_EPOCH.to_string(), "2".to_string());
    assert!(obs.on_connected(&initial_attrs));
    assert_eq!(sm.effective_state(), VisitorContentConsentState::Granted);
    assert_eq!(sm.effective_epoch(), 2);

    // Reconnecting is a strict no-op.
    obs.on_reconnecting();
    assert_eq!(sm.effective_state(), VisitorContentConsentState::Granted);
    assert_eq!(sm.effective_epoch(), 2);

    // Empty identities MUST NOT match ("" == "" prevented!).
    let mut withdraw_diff = BTreeMap::new();
    withdraw_diff.insert(CONSENT_ATTR_CONTENT_DELIVERY.to_string(), "withdrawn".to_string());
    assert!(!obs.on_participant_attributes_changed("", "", &initial_attrs, &withdraw_diff));
    assert!(!obs.on_participant_attributes_changed("other", "local_1", &initial_attrs, &withdraw_diff));

    // Partial diff on matching local identity merges full participant_attributes + changed_attributes!
    assert!(obs.on_participant_attributes_changed(
        "local_1",
        "local_1",
        &initial_attrs,
        &withdraw_diff
    ));
    assert_eq!(sm.effective_state(), VisitorContentConsentState::Withdrawn);
    assert_eq!(sm.effective_epoch(), 2);

    // Same-epoch regression back to granted or stale epoch 1 must be ignored.
    assert!(!sm.apply(ConsentSnapshot {
        state: VisitorContentConsentState::Granted,
        epoch: 2,
    }));
    assert!(!sm.apply(ConsentSnapshot {
        state: VisitorContentConsentState::Granted,
        epoch: 1,
    }));

    // Reconnected at higher epoch 3 advances cleanly.
    let mut epoch3 = BTreeMap::new();
    epoch3.insert(CONSENT_ATTR_CONTENT_DELIVERY.to_string(), "granted".to_string());
    epoch3.insert(CONSENT_ATTR_EPOCH.to_string(), "3".to_string());
    assert!(obs.on_reconnected(&epoch3));
    assert_eq!(sm.effective_state(), VisitorContentConsentState::Granted);
    assert_eq!(sm.effective_epoch(), 3);

    sm.unsubscribe(sub_id);
    assert_eq!(events.lock().unwrap().len(), 3);
}

#[test]
fn e2ee_key_poller_stages_future_before_active_hkdf_and_retains_on_429() {
    #[derive(Default)]
    struct RecordingSink {
        ops: Mutex<Vec<String>>,
        installed_bytes: Mutex<Vec<(String, u32, Vec<u8>)>>,
    }
    impl MediaKeySink for RecordingSink {
        fn install_media_key(
            &self,
            key_data: &[u8],
            participant_identity: &str,
            key_index: u32,
        ) -> Result<(), OneSayError> {
            self.ops
                .lock()
                .unwrap()
                .push(format!("install:{participant_identity}:{key_index}"));
            self.installed_bytes.lock().unwrap().push((
                participant_identity.to_string(),
                key_index,
                key_data.to_vec(),
            ));
            Ok(())
        }
        fn activate_sender_key_index(
            &self,
            key_index: u32,
            participant_identity: &str,
        ) -> Result<(), OneSayError> {
            self.ops
                .lock()
                .unwrap()
                .push(format!("activate:{participant_identity}:{key_index}"));
            Ok(())
        }
    }

    let raw_key_active = [0x11u8; 32];
    let raw_key_future = [0x22u8; 32];
    let raw_key_recv = [0x33u8; 32];
    let fail_next = Arc::new(AtomicBool::new(false));
    let fail_clone = Arc::clone(&fail_next);

    let fetcher = Arc::new(move || -> Result<RTCMediaKeysResource, OneSayError> {
        if fail_clone.load(Ordering::SeqCst) {
            return Err(OneSayError {
                code: Some(OneSayErrorCode::RateLimited),
                raw_code: "rate_limited".to_string(),
                status: Some(429),
                error_type: "sdk.http_rate_limited".to_string(),
                message: "rate limited".to_string(),
                request_id: None,
                retry_after_ms: Some(1000),
                details: None,
                retryable: true,
            });
        }
        Ok(RTCMediaKeysResource {
            connection_id: "conn_e2ee_1".to_string(),
            connection_generation: 1,
            media_encryption: "e2ee".to_string(),
            key_model: None,
            root_version: "1".to_string(),
            issued_at: "2030-01-01T00:00:00Z".to_string(),
            expires_at: Some("2030-01-01T02:00:00Z".to_string()),
            sender: Some(RTCMediaKeySender {
                publisher_identity: "local_user".to_string(),
                keys: Some(vec![
                    RTCMediaKeyEntry {
                        epoch: 1,
                        key_index: 1,
                        starts_at: "2030-01-01T00:00:00Z".to_string(),
                        ends_at: "2030-01-01T01:00:00Z".to_string(),
                        key: base64_encode_std(&raw_key_active),
                    },
                    RTCMediaKeyEntry {
                        epoch: 2,
                        key_index: 2,
                        starts_at: "2030-01-01T01:30:00Z".to_string(), // > 1h ahead -> staged, not prematurely activated
                        ends_at: "2030-01-01T02:30:00Z".to_string(),
                        key: base64_encode_std(&raw_key_future),
                    },
                ]),
                current_key: None,
            }),
            receivers: vec![RTCMediaKeyReceiver {
                publication_id: Some("pub_agent".to_string()),
                publisher_identity: "agent_1".to_string(),
                keys: Some(vec![RTCMediaKeyEntry {
                    epoch: 1,
                    key_index: 1,
                    starts_at: "2030-01-01T00:00:00Z".to_string(),
                    ends_at: "2030-01-01T01:00:00Z".to_string(),
                    key: base64_encode_std(&raw_key_recv),
                }]),
                current_key: None,
            }],
        })
    });

    let sink = Arc::new(RecordingSink::default());
    let errors_seen = Arc::new(Mutex::new(Vec::<E2eeKeyPollErrorEvent>::new()));
    let errs_clone = Arc::clone(&errors_seen);
    let now_fixed = parse_rfc3339_utc("2030-01-01T00:05:00Z").expect("now");

    let mut cfg = E2eeKeyPollerConfig::with_fetcher(
        "conn_e2ee_1",
        1,
        fetcher,
        Arc::clone(&sink) as Arc<dyn MediaKeySink>,
    );
    cfg.derive_hkdf = true;
    cfg.hkdf_salt = b"onesay-e2ee-salt".to_vec();
    cfg.hkdf_info_prefix = "onesay.e2ee:".to_string();
    cfg.now_fn = Some(Arc::new(move || now_fixed));
    cfg.on_error = Some(Arc::new(move |evt| {
        errs_clone.lock().unwrap().push(evt);
    }));

    let poller = OneSayE2eeKeyPoller::new(cfg).expect("poller");
    assert!(poller.refresh_once());

    // Exact installation order: receiver -> FUTURE sender epoch 2 -> ACTIVE sender epoch 1 -> activate 1!
    assert_eq!(
        *sink.ops.lock().unwrap(),
        vec![
            "install:agent_1:1",
            "install:local_user:2",
            "install:local_user:1",
            "activate:local_user:1",
        ]
    );

    // Verify HKDF-SHA256 derived key bytes match RFC 5869 directly.
    let expected_active_hkdf = hkdf_sha256(
        &raw_key_active,
        b"onesay-e2ee-salt",
        b"onesay.e2ee:local_user:1",
        32,
    )
    .expect("hkdf");
    let installed = sink.installed_bytes.lock().unwrap();
    let active_entry = installed
        .iter()
        .find(|(id, idx, _)| id == "local_user" && *idx == 1)
        .expect("active installed");
    assert_eq!(active_entry.2, expected_active_hkdf);

    // Transient HTTP 429 retains existing keys and increments consecutive_failures without dropping call.
    fail_next.store(true, Ordering::SeqCst);
    assert!(!poller.refresh_once());
    let stats_after_429 = poller.stats();
    assert_eq!(stats_after_429.installed_key_count, 3);
    assert_eq!(stats_after_429.active_sender_epoch, Some(1));
    assert_eq!(stats_after_429.active_sender_key_index, Some(1));
    assert_eq!(stats_after_429.consecutive_failures, 1);
    let recorded_errs = errors_seen.lock().unwrap();
    assert_eq!(recorded_errs.len(), 1);
    assert!(recorded_errs[0].retained_existing_keys);

    // Background polling start/stop exits cleanly.
    poller.start(false);
    poller.stop();
}

#[test]
fn fetch_call_end_reason_and_transparent_livekit_connect_helpers() {
    let mock_api = Arc::new(MockControlApi {
        create_keys: Mutex::new(Vec::new()),
        create_responses: Mutex::new(vec![
            RtcConnectionCreateResult::Admitted(Box::new(admitted_resource("room_lk_1", "appsess_1"))),
            RtcConnectionCreateResult::Admitted(Box::new(admitted_resource("room_lk_1", "appsess_1"))),
        ]),
        device_states: Mutex::new(vec![DeviceAgentCallState {
            id: "dac_old".to_string(),
            state: "ended".to_string(),
            room_id: "room_history_old".to_string(),
            end_reason: Some("budget_exceeded".to_string()),
        }]),
        connection_resource: Mutex::new(Some(RTCConnectionResource {
            connection_id: "conn_rev_1".to_string(),
            room_id: "room_rev_1".to_string(),
            participant_id: "part_1".to_string(),
            app_session_id: "appsess_1".to_string(),
            service_kind: "voice_agent".to_string(),
            connection_generation: 1,
            state: "revoked".to_string(),
            expires_at: "2030-01-01T00:00:00Z".to_string(),
            revoked_at: Some("2030-01-01T00:01:00Z".to_string()),
        })),
    });

    // Requesting explicit room_id absent from history returns Ok(None) (NEVER misreports old call!).
    let unmatched = fetch_call_end_reason(
        mock_api.as_ref(),
        &CallEndDiagnosisRequest {
            connection_id: None,
            device_id: Some("dev_1".to_string()),
            room_id: Some("room_current_missing".to_string()),
        },
    )
    .expect("unmatched call ok");
    assert_eq!(unmatched, None);

    // Matching room_id returns exact end_reason.
    let matched = fetch_call_end_reason(
        mock_api.as_ref(),
        &CallEndDiagnosisRequest {
            connection_id: None,
            device_id: Some("dev_1".to_string()),
            room_id: Some("room_history_old".to_string()),
        },
    )
    .expect("matched")
    .expect("some diagnosis");
    assert_eq!(matched.end_reason.as_deref(), Some("budget_exceeded"));

    // Connection ID revoked surfaces end_reason = "revoked".
    let rev_diag = fetch_call_end_reason(
        mock_api.as_ref(),
        &CallEndDiagnosisRequest {
            connection_id: Some("conn_rev_1".to_string()),
            device_id: None,
            room_id: None,
        },
    )
    .expect("revoked")
    .expect("some diag");
    assert_eq!(rev_diag.end_reason.as_deref(), Some("revoked"));

    // Transparent sync & async LiveKit room composition helpers return unmodified caller handle.
    let ts = OneSayTokenSource::authenticated(
        AuthenticatedConfig::new(
            Arc::clone(&mock_api) as Arc<dyn ControlApi>,
            "room_lk_1",
            "appsess_1",
        ),
        TokenSourceOptions::default(),
    )
    .expect("ts");

    #[derive(Debug, PartialEq)]
    struct FakeUpstreamRoom(String);

    let (room_sync, meta_sync) = connect_with_token_source(
        &ts,
        Some("Rust Participant"),
        |url, tok| -> Result<FakeUpstreamRoom, &'static str> {
            assert_eq!(url, "wss://realtime.onesay.com");
            assert_eq!(tok.split('.').count(), 3);
            Ok(FakeUpstreamRoom("native-livekit-handle".to_string()))
        },
    )
    .expect("sync connect");
    assert_eq!(room_sync, FakeUpstreamRoom("native-livekit-handle".to_string()));
    assert_eq!(meta_sync.room_name, "room_lk_1");
    assert_eq!(meta_sync.participant_name, "Rust Participant");

    // Async variant preserves Room(E) errors verbatim without collapsing.
    let async_err = block_on_ready(connect_with_token_source_async(
        &ts,
        None,
        |creds| async move {
            assert_eq!(creds.server_url(), "wss://realtime.onesay.com");
            Err::<FakeUpstreamRoom, &str>("upstream-livekit-connect-error")
        },
    ))
    .expect_err("must preserve upstream error");
    assert_eq!(async_err, ConnectError::Room("upstream-livekit-connect-error"));

    let profile = LiveKitE2eeKeyProviderProfile::onesay_default();
    assert_eq!(profile.keyring_size, 16);
    assert_eq!(profile.ratchet_window_size, 0);
    assert_eq!(profile.failure_tolerance, -1);
    assert!(!profile.shared_key);
}

#[test]
fn consent_observer_accepts_upstream_livekit_hashmap_attributes_directly() {
    let sm = Arc::new(OneSayConsentStateMachine::new(None));
    let observer = OneSayConsentObserver::new(Arc::clone(&sm), None);

    let mut initial_hash = HashMap::new();
    initial_hash.insert(
        CONSENT_ATTR_CONTENT_DELIVERY.to_string(),
        "granted".to_string(),
    );
    initial_hash.insert(CONSENT_ATTR_EPOCH.to_string(), "1".to_string());
    assert_eq!(
        parse_consent_from_attributes(&initial_hash),
        Some(ConsentSnapshot {
            state: VisitorContentConsentState::Granted,
            epoch: 1,
        })
    );
    assert!(observer.on_connected(&initial_hash));
    assert_eq!(sm.effective_state(), VisitorContentConsentState::Granted);
    assert_eq!(sm.effective_epoch(), 1);

    // Partial HashMap diff overrides state while inheriting epoch from full HashMap attributes.
    let mut diff_hash = HashMap::new();
    diff_hash.insert(
        CONSENT_ATTR_CONTENT_DELIVERY.to_string(),
        "withdrawn".to_string(),
    );
    assert!(observer.on_participant_attributes_changed(
        "part_lk",
        "part_lk",
        &initial_hash,
        &diff_hash
    ));
    assert_eq!(sm.effective_state(), VisitorContentConsentState::Withdrawn);
    assert_eq!(sm.effective_epoch(), 1);

    let mut reconn_hash = HashMap::new();
    reconn_hash.insert(
        CONSENT_ATTR_CONTENT_DELIVERY.to_string(),
        "granted".to_string(),
    );
    reconn_hash.insert(CONSENT_ATTR_EPOCH.to_string(), "2".to_string());
    assert!(observer.on_reconnected(&reconn_hash));
    assert_eq!(sm.effective_state(), VisitorContentConsentState::Granted);
    assert_eq!(sm.effective_epoch(), 2);
}

#[test]
fn e2ee_key_poller_cancels_scheduled_activation_promptly_and_reclaims_handles() {
    #[derive(Default)]
    struct SimpleSink {
        activations: Mutex<Vec<(u32, String)>>,
    }
    impl MediaKeySink for SimpleSink {
        fn install_media_key(&self, _k: &[u8], _id: &str, _idx: u32) -> Result<(), OneSayError> {
            Ok(())
        }
        fn activate_sender_key_index(&self, idx: u32, id: &str) -> Result<(), OneSayError> {
            self.activations.lock().unwrap().push((idx, id.to_string()));
            Ok(())
        }
    }

    let key_b64 = base64_encode_std(&[0x44u8; 32]);
    let now_ts = parse_rfc3339_utc("2026-12-08T12:00:00Z").expect("now");
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_clone = Arc::clone(&phase);

    let fetcher: onesay_sdk::rtc::MediaKeysFetcher = Arc::new(move || {
        let step = phase_clone.load(Ordering::SeqCst);
        let sender_keys = match step {
            0 => vec![
                RTCMediaKeyEntry {
                    epoch: 1,
                    key_index: 1,
                    key: key_b64.clone(),
                    starts_at: "2026-12-08T11:59:00Z".to_string(),
                    ends_at: "2026-12-08T12:30:00Z".to_string(),
                },
                // Future epoch 2 in +30 minutes.
                RTCMediaKeyEntry {
                    epoch: 2,
                    key_index: 2,
                    key: key_b64.clone(),
                    starts_at: "2026-12-08T12:30:00Z".to_string(),
                    ends_at: "2026-12-08T13:00:00Z".to_string(),
                },
            ],
            1 => vec![
                RTCMediaKeyEntry {
                    epoch: 1,
                    key_index: 1,
                    key: key_b64.clone(),
                    starts_at: "2026-12-08T11:59:00Z".to_string(),
                    ends_at: "2026-12-08T12:30:00Z".to_string(),
                },
                // Supersede pending future epoch 2 with epoch 3 (+30 minutes).
                RTCMediaKeyEntry {
                    epoch: 3,
                    key_index: 3,
                    key: key_b64.clone(),
                    starts_at: "2026-12-08T12:30:00Z".to_string(),
                    ends_at: "2026-12-08T13:00:00Z".to_string(),
                },
            ],
            2 => vec![
                // No future epoch: must cancel & reap pending 30-minute activation immediately.
                RTCMediaKeyEntry {
                    epoch: 1,
                    key_index: 1,
                    key: key_b64.clone(),
                    starts_at: "2026-12-08T11:59:00Z".to_string(),
                    ends_at: "2026-12-08T12:30:00Z".to_string(),
                },
            ],
            _ => vec![
                RTCMediaKeyEntry {
                    epoch: 1,
                    key_index: 1,
                    key: key_b64.clone(),
                    starts_at: "2026-12-08T11:59:00Z".to_string(),
                    ends_at: "2026-12-08T12:30:00Z".to_string(),
                },
                // Short-lived future epoch 4 (+25 ms) that runs to completion.
                RTCMediaKeyEntry {
                    epoch: 4,
                    key_index: 4,
                    key: key_b64.clone(),
                    starts_at: "2026-12-08T12:00:00.025Z".to_string(),
                    ends_at: "2026-12-08T13:00:00Z".to_string(),
                },
            ],
        };
        Ok(RTCMediaKeysResource {
            connection_id: "conn_cancel".to_string(),
            connection_generation: 1,
            media_encryption: "e2ee".to_string(),
            key_model: None,
            root_version: "1".to_string(),
            issued_at: "2026-12-08T11:59:00Z".to_string(),
            expires_at: Some("2026-12-08T14:00:00Z".to_string()),
            sender: Some(RTCMediaKeySender {
                publisher_identity: "part_cancel".to_string(),
                keys: Some(sender_keys),
                current_key: None,
            }),
            receivers: vec![],
        })
    });

    let sink = Arc::new(SimpleSink::default());
    let mut cfg = E2eeKeyPollerConfig::with_fetcher(
        "conn_cancel",
        1,
        fetcher,
        Arc::clone(&sink) as Arc<dyn MediaKeySink>,
    );
    cfg.now_fn = Some(Arc::new(move || now_ts));
    let poller = OneSayE2eeKeyPoller::new(cfg).expect("poller");

    assert!(poller.refresh_once());
    assert_eq!(poller.pending_activation_thread_count(), 1);

    // Replacing future epoch 2 with epoch 3 wakes & reaps the old thread promptly without accumulating handles.
    phase.store(1, Ordering::SeqCst);
    let t0 = Instant::now();
    assert!(poller.refresh_once());
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "replacing pending activation must wake promptly, took {:?}",
        t0.elapsed()
    );
    assert_eq!(poller.pending_activation_thread_count(), 1);

    // Removing future epochs cancels & reaps the 30-minute waiter immediately (no lost wakeup).
    phase.store(2, Ordering::SeqCst);
    let t1 = Instant::now();
    assert!(poller.refresh_once());
    assert!(
        t1.elapsed() < Duration::from_secs(1),
        "cancelling pending activation must wake promptly, took {:?}",
        t1.elapsed()
    );
    assert_eq!(poller.pending_activation_thread_count(), 0);

    // Schedule a 25ms activation, let it fire, then verify finished handle is reclaimed on next poll.
    phase.store(3, Ordering::SeqCst);
    assert!(poller.refresh_once());
    let wait_start = Instant::now();
    while poller.stats().active_sender_epoch != Some(4) && wait_start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(poller.stats().active_sender_epoch, Some(4));

    phase.store(0, Ordering::SeqCst);
    assert!(poller.refresh_once());
    assert_eq!(poller.pending_activation_thread_count(), 0);
    poller.stop();
}

#[test]
fn connection_material_validates_ipv6_suffix_and_ports_and_sleep_tracked_wakes_on_clear() {
    let make_admitted_with_url = |server_url: &str| {
        let mut res = admitted_resource("room_url", "appsess_url");
        res.connection_material.server_url = server_url.to_string();
        res
    };

    for bad_url in [
        "ws://[::1]evil:7880",
        "ws://[::1]:",
        "ws://[::1]:0",
        "ws://[::1]:70000",
        "ws://[::1]:+7880",
        "wss://realtime.onesay.com:abc",
        "wss://realtime.onesay.com:0",
        "wss://realtime.onesay.com:443:80",
        "wss://realtime.onesay.com:99999",
    ] {
        let mock = Arc::new(MockControlApi {
            create_keys: Mutex::new(Vec::new()),
            create_responses: Mutex::new(vec![RtcConnectionCreateResult::Admitted(Box::new(
                make_admitted_with_url(bad_url),
            ))]),
            device_states: Mutex::new(Vec::new()),
            connection_resource: Mutex::new(None),
        });
        let ts = OneSayTokenSource::authenticated(
            AuthenticatedConfig::new(mock as Arc<dyn ControlApi>, "room_url", "appsess_url"),
            TokenSourceOptions::default(),
        )
        .expect("ts");
        let err = ts
            .fetch(None)
            .expect_err("malformed server_url authority/port must be rejected");
        assert_eq!(
            err.error_type, "sdk.response_invalid",
            "expected sdk.response_invalid for '{bad_url}'"
        );
    }

    for good_url in [
        "ws://[::1]:7880",
        "ws://[::1]",
        "wss://realtime.onesay.com:443",
        "wss://realtime.onesay.com",
    ] {
        let mock = Arc::new(MockControlApi {
            create_keys: Mutex::new(Vec::new()),
            create_responses: Mutex::new(vec![RtcConnectionCreateResult::Admitted(Box::new(
                make_admitted_with_url(good_url),
            ))]),
            device_states: Mutex::new(Vec::new()),
            connection_resource: Mutex::new(None),
        });
        let ts = OneSayTokenSource::authenticated(
            AuthenticatedConfig::new(mock as Arc<dyn ControlApi>, "room_url", "appsess_url"),
            TokenSourceOptions::default(),
        )
        .expect("ts");
        let creds = ts.fetch(None).expect("valid server_url must succeed");
        assert_eq!(creds.server_url(), good_url);
    }

    // Default condvar sleep_tracked respects deadline and wakes immediately on clear_secrets().
    let mock_wait = Arc::new(MockControlApi {
        create_keys: Mutex::new(Vec::new()),
        create_responses: Mutex::new(vec![
            RtcConnectionCreateResult::Preparing(RTCRoomPreparationAcceptedResource {
                room_id: "room_sleep".to_string(),
                state: "preparing".to_string(),
                retry_after_ms: 4000,
            }),
            RtcConnectionCreateResult::Admitted(Box::new(admitted_resource(
                "room_sleep",
                "appsess_sleep",
            ))),
        ]),
        device_states: Mutex::new(Vec::new()),
        connection_resource: Mutex::new(None),
    });
    let ts_wait = Arc::new(
        OneSayTokenSource::authenticated(
            AuthenticatedConfig::new(
                mock_wait as Arc<dyn ControlApi>,
                "room_sleep",
                "appsess_sleep",
            ),
            TokenSourceOptions::default(),
        )
        .expect("ts_wait"),
    );
    let ts_clear = Arc::clone(&ts_wait);
    let started = Instant::now();
    let handle = thread::spawn(move || ts_wait.fetch(None));
    thread::sleep(Duration::from_millis(30));
    ts_clear.clear_secrets();
    let cancelled_err = handle
        .join()
        .expect("join")
        .expect_err("clear_secrets must abort retry sleep immediately");
    assert_eq!(cancelled_err.error_type, "sdk.request_cancelled");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "clear_secrets must wake sleep_tracked promptly, took {:?}",
        started.elapsed()
    );
}
