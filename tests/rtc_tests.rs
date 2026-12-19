use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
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
    RTCConnectionMaterial, RTCConnectionResource, RTCMediaKeyEntry, RTCMediaKeyGeneration,
    RTCMediaKeyReceiver, RTCMediaKeySender, RTCMediaKeysResource, RTCRoomPreparationAcceptedResource,
    VisitorConsentRequest, VisitorConsentWithdrawRequest, VisitorContentConsentDecisionInput,
    VisitorContentConsentResource, VisitorContentConsentState,
};
use onesay_sdk::control::generated_spec::{
    OneSayEnvironment, OneSayErrorCode, IDEMPOTENCY_KEY_HEADER, REGISTRY_DIGEST_HEADER,
};
use onesay_sdk::control::transport::{HttpRequest, HttpResponse, HttpTransport, StdHttpTransport};
use onesay_sdk::crypto::{base64_encode_std, base64_encode_url_nopad};
use onesay_sdk::rtc::{
    connect_with_token_source, connect_with_token_source_async, fetch_call_end_reason,
    is_server_rotation_notice, parse_consent_from_attributes, AuthenticatedConfig,
    CallEndDiagnosisRequest, ConnectError, ConsentSnapshot, DeviceConfig, GuestConfig,
    LiveKitE2eeKeyProviderProfile, LocalIdentityFn, MediaKeyControllerConfig, MediaKeyRunAfterFn,
    MediaKeySink, MediaKeyTask, MediaKeysReader, OneSayConsentObserver, OneSayConsentStateMachine,
    OneSayMediaKeyController, OneSayTokenSource, TokenSourceOptions, CONSENT_ATTR_CONTENT_DELIVERY,
    CONSENT_ATTR_EPOCH, E2EE_KEYRING_SIZE, E2EE_MAX_BACKOFF_RETRIES, E2EE_MAX_RECEIVERS,
    E2EE_MAX_ROTATION_NOTICE_BYTES, E2EE_REFRESH_BACKOFF, E2EE_ROTATION_TOPIC,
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
    assert_send_sync::<OneSayMediaKeyController>();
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

const E2EE_CONNECTION: &str = "conn_e2ee";
const E2EE_ROOM: &str = "room_e2ee";

fn media_identity(fill: char) -> String {
    std::iter::repeat_n(fill, 32).collect()
}

fn key_tag(identity: &str, version: i64) -> u8 {
    identity.as_bytes()[0].wrapping_add(version as u8)
}

fn generation_key(identity: &str, generation: i64) -> RTCMediaKeyGeneration {
    RTCMediaKeyGeneration {
        key_generation: generation,
        key_index: (generation % 16) as i32,
        key: base64_encode_std(&[key_tag(identity, generation); 32]),
    }
}

fn generation_resource(sender: Option<(&str, i64)>, receivers: &[(&str, i64)]) -> RTCMediaKeysResource {
    RTCMediaKeysResource {
        connection_id: E2EE_CONNECTION.to_string(),
        connection_generation: 1,
        media_encryption: "e2ee".to_string(),
        key_model: Some("generation".to_string()),
        root_version: "1".to_string(),
        issued_at: "2030-01-01T00:00:00Z".to_string(),
        expires_at: None,
        sender: sender.map(|(identity, generation)| RTCMediaKeySender {
            publisher_identity: identity.to_string(),
            keys: None,
            current_key: Some(generation_key(identity, generation)),
        }),
        receivers: receivers
            .iter()
            .map(|(identity, generation)| RTCMediaKeyReceiver {
                publication_id: None,
                publisher_identity: identity.to_string(),
                keys: None,
                current_key: Some(generation_key(identity, *generation)),
            })
            .collect(),
    }
}

fn rotation_notice(room: &str, identity: &str, generation: i64, reason: &str) -> Vec<u8> {
    format!(
        r#"{{"v":1,"room_id":"{room}","publisher_identity":"{identity}","key_generation":{generation},"reason":"{reason}"}}"#
    )
    .into_bytes()
}

fn rate_limited_error() -> OneSayError {
    OneSayError {
        code: Some(OneSayErrorCode::RateLimited),
        raw_code: "rate_limited".to_string(),
        status: Some(429),
        error_type: "sdk.http_rate_limited".to_string(),
        message: "rate limited".to_string(),
        request_id: None,
        retry_after_ms: Some(1000),
        details: None,
        retryable: true,
    }
}

#[derive(Default)]
struct RecordingMediaKeySink {
    ops: Mutex<Vec<String>>,
    materials: Mutex<Vec<Vec<u8>>>,
    /// The next this many `activate_sender_key_index` calls fail (each call is still recorded).
    activation_failures: Mutex<usize>,
}

impl RecordingMediaKeySink {
    fn ops(&self) -> Vec<String> {
        self.ops.lock().unwrap().clone()
    }
}

impl MediaKeySink for RecordingMediaKeySink {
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
        self.materials.lock().unwrap().push(key_data.to_vec());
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
        let mut left = self.activation_failures.lock().unwrap();
        if *left > 0 {
            *left -= 1;
            return Err(activation_error());
        }
        Ok(())
    }
}

fn activation_error() -> OneSayError {
    OneSayError {
        code: Some(OneSayErrorCode::ServiceUnavailable),
        raw_code: "service_unavailable".to_string(),
        status: None,
        error_type: "test.frame_cryptor_unavailable".to_string(),
        message: "frame cryptor unavailable".to_string(),
        request_id: None,
        retry_after_ms: None,
        details: None,
        retryable: true,
    }
}

/// Injected one-shot scheduler: zero-delay tasks run inline, delayed tasks wait for `fire_next`.
#[derive(Default)]
struct ManualScheduler {
    delays: Mutex<Vec<Duration>>,
    pending: Mutex<Vec<MediaKeyTask>>,
}

impl ManualScheduler {
    fn hook(self: &Arc<Self>) -> MediaKeyRunAfterFn {
        let scheduler = Arc::clone(self);
        Arc::new(move |delay: Duration, task: MediaKeyTask| {
            if delay.is_zero() {
                task();
            } else {
                scheduler.delays.lock().unwrap().push(delay);
                scheduler.pending.lock().unwrap().push(task);
            }
        })
    }

    fn fire_next(&self) -> bool {
        let task = {
            let mut pending = self.pending.lock().unwrap();
            if pending.is_empty() {
                None
            } else {
                Some(pending.remove(0))
            }
        };
        match task {
            Some(task) => {
                task();
                true
            }
            None => false,
        }
    }

    fn delays(&self) -> Vec<Duration> {
        self.delays.lock().unwrap().clone()
    }

    fn pending_count(&self) -> usize {
        self.pending.lock().unwrap().len()
    }
}

struct MediaKeyHarness {
    controller: OneSayMediaKeyController,
    sink: Arc<RecordingMediaKeySink>,
    reads: Arc<AtomicUsize>,
    response: Arc<Mutex<Result<RTCMediaKeysResource, OneSayError>>>,
    failures: Arc<Mutex<Vec<OneSayError>>>,
    scheduler: Arc<ManualScheduler>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl MediaKeyHarness {
    fn new(initial: Result<RTCMediaKeysResource, OneSayError>, local_identity: Option<String>) -> Self {
        let sink = Arc::new(RecordingMediaKeySink::default());
        let reads = Arc::new(AtomicUsize::new(0));
        let response = Arc::new(Mutex::new(initial));
        let failures = Arc::new(Mutex::new(Vec::new()));
        let scheduler = Arc::new(ManualScheduler::default());
        let gate = Arc::new((Mutex::new(true), Condvar::new()));

        let read_count = Arc::clone(&reads);
        let read_response = Arc::clone(&response);
        let read_gate = Arc::clone(&gate);
        let read: MediaKeysReader = Arc::new(move || {
            read_count.fetch_add(1, Ordering::SeqCst);
            let (open, wake) = &*read_gate;
            drop(wake.wait_while(open.lock().unwrap(), |open| !*open).unwrap());
            read_response.lock().unwrap().clone()
        });
        let mut config = MediaKeyControllerConfig::with_reader(
            E2EE_CONNECTION,
            E2EE_ROOM,
            1,
            read,
            Arc::clone(&sink) as Arc<dyn MediaKeySink>,
        );
        let failed = Arc::clone(&failures);
        config.failed = Some(Arc::new(move |error| failed.lock().unwrap().push(error)));
        config.local_identity = local_identity.map(|identity| {
            let getter: LocalIdentityFn = Arc::new(move || Some(identity.clone()));
            getter
        });
        config.run_after = Some(scheduler.hook());
        let controller = OneSayMediaKeyController::new(config).expect("controller");
        Self {
            controller,
            sink,
            reads,
            response,
            failures,
            scheduler,
            gate,
        }
    }

    fn set_response(&self, next: Result<RTCMediaKeysResource, OneSayError>) {
        *self.response.lock().unwrap() = next;
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn set_gate(&self, open: bool) {
        let (flag, wake) = &*self.gate;
        *flag.lock().unwrap() = open;
        wake.notify_all();
    }

    fn failures(&self) -> usize {
        self.failures.lock().unwrap().len()
    }
}

#[test]
fn media_key_controller_installs_generation_receivers_first_then_sender_and_activates() {
    let sender = media_identity('a');
    let peer_zero = media_identity('b');
    let peer_five = media_identity('c');
    let h = MediaKeyHarness::new(
        Ok(generation_resource(
            Some((&sender, 2)),
            &[(&peer_zero, 0), (&peer_five, 5)],
        )),
        None,
    );

    h.controller.refresh().expect("join-time refresh");
    assert_eq!(h.reads(), 1);
    assert_eq!(
        h.sink.ops(),
        vec![
            format!("install:{peer_zero}:0"),
            format!("install:{peer_five}:5"),
            format!("install:{sender}:2"),
            format!("activate:{sender}:2"),
        ]
    );
    assert_eq!(
        *h.sink.materials.lock().unwrap(),
        vec![
            vec![key_tag(&peer_zero, 0); 32],
            vec![key_tag(&peer_five, 5); 32],
            vec![key_tag(&sender, 2); 32],
        ]
    );
    assert_eq!(h.controller.active_sender_key_index(), Some(2));

    // The same generations again install nothing.
    h.controller.refresh().expect("idempotent refresh");
    assert_eq!(h.reads(), 2);
    assert_eq!(h.sink.ops().len(), 4);

    // A receiver generation bump installs that receiver, then re-installs and re-activates the sender.
    h.set_response(Ok(generation_resource(
        Some((&sender, 2)),
        &[(&peer_zero, 17), (&peer_five, 5)],
    )));
    h.controller.refresh().expect("receiver bump");
    assert_eq!(
        h.sink.ops()[4..],
        [
            format!("install:{peer_zero}:1"),
            format!("install:{sender}:2"),
            format!("activate:{sender}:2"),
        ]
    );

    // A local track published later gets the active sender index through the sink again.
    h.controller.on_local_track_published().expect("re-activate");
    assert_eq!(h.sink.ops().last().unwrap(), &format!("activate:{sender}:2"));

    // No periodic read was ever scheduled.
    assert!(h.scheduler.delays().is_empty());
    assert_eq!(h.scheduler.pending_count(), 0);
    assert_eq!(h.reads(), 3);
    assert_eq!(h.failures(), 0);
}

#[test]
fn media_key_controller_records_the_sender_only_after_activation_so_a_failed_activation_retries() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    let h = MediaKeyHarness::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])), None);
    *h.sink.activation_failures.lock().unwrap() = 1;

    let err = h.controller.refresh().expect_err("the failed activation surfaces from refresh");
    assert_eq!(err.error_type, "test.frame_cryptor_unavailable");
    assert_eq!(
        h.sink.ops(),
        vec![
            format!("install:{peer}:0"),
            format!("install:{sender}:2"),
            format!("activate:{sender}:2"),
        ]
    );
    assert_eq!(h.controller.active_sender_key_index(), None);

    // The receiver stays installed; the sender was never recorded, so it is installed and activated again.
    h.controller.refresh().expect("refresh after the failed activation");
    assert_eq!(
        h.sink.ops()[3..],
        [format!("install:{sender}:2"), format!("activate:{sender}:2")]
    );
    assert_eq!(h.controller.active_sender_key_index(), Some(2));

    // Now recorded: the same response installs nothing.
    h.controller.refresh().expect("idempotent refresh");
    assert_eq!(h.sink.ops().len(), 5);
    assert_eq!(h.reads(), 3);
    assert!(h.scheduler.delays().is_empty());
    assert_eq!(h.failures(), 0);
}

#[test]
fn media_key_controller_background_refresh_retries_a_failed_sender_activation() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    let h = MediaKeyHarness::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])), None);
    h.controller.refresh().expect("join");
    assert_eq!(h.sink.ops().len(), 3);

    *h.sink.activation_failures.lock().unwrap() = 1;
    h.set_response(Ok(generation_resource(Some((&sender, 3)), &[(&peer, 0)])));
    h.controller
        .on_rotation_notice(&rotation_notice(E2EE_ROOM, &sender, 3, "member_revoked"));
    assert_eq!(h.reads(), 2);
    assert_eq!(
        h.sink.ops()[3..],
        [format!("install:{sender}:3"), format!("activate:{sender}:3")]
    );
    assert_eq!(h.controller.active_sender_key_index(), Some(2));
    assert_eq!(h.scheduler.delays(), vec![Duration::from_secs(1)]);
    assert_eq!(h.failures(), 0);

    // The one-shot retry installs and activates the sender again.
    assert!(h.scheduler.fire_next());
    assert_eq!(h.reads(), 3);
    assert_eq!(
        h.sink.ops()[5..],
        [format!("install:{sender}:3"), format!("activate:{sender}:3")]
    );
    assert_eq!(h.controller.active_sender_key_index(), Some(3));
    assert_eq!(h.scheduler.pending_count(), 0);
    assert_eq!(h.scheduler.delays().len(), 1);
    assert_eq!(h.failures(), 0);
}

#[test]
fn media_key_controller_fails_closed_on_invalid_generation_responses() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    let valid = generation_resource(Some((&sender, 2)), &[(&peer, 3)]);

    let mut cases: Vec<(&str, RTCMediaKeysResource)> = Vec::new();
    let mut only_keys = valid.clone();
    only_keys.receivers[0].current_key = None;
    only_keys.receivers[0].keys = Some(vec![RTCMediaKeyEntry {
        epoch: 63_115_200,
        key_index: 0,
        starts_at: "2030-01-01T00:00:00Z".to_string(),
        ends_at: "2030-01-01T00:00:30Z".to_string(),
        key: base64_encode_std(&[7u8; 32]),
    }]);
    cases.push(("receiver with only keys", only_keys));
    let mut no_sender_key = valid.clone();
    no_sender_key.sender.as_mut().unwrap().current_key = None;
    cases.push(("sender without current_key", no_sender_key));
    let mut wrong_index = valid.clone();
    wrong_index.receivers[0].current_key.as_mut().unwrap().key_index = 4;
    cases.push(("key_index != key_generation % 16", wrong_index));
    let mut unknown_model = valid.clone();
    unknown_model.key_model = Some("epoch".to_string());
    cases.push(("unknown key_model", unknown_model));
    let mut duplicate = valid.clone();
    let repeated = duplicate.receivers[0].clone();
    duplicate.receivers.push(repeated);
    cases.push(("duplicate receiver", duplicate));
    let mut collision = valid.clone();
    collision.sender.as_mut().unwrap().publisher_identity = peer.clone();
    cases.push(("sender collides with receiver", collision));
    let mut other_connection = valid.clone();
    other_connection.connection_id = "conn_other".to_string();
    cases.push(("other connection", other_connection));
    let mut other_generation = valid.clone();
    other_generation.connection_generation = 2;
    cases.push(("other connection generation", other_generation));
    let mut not_e2ee = valid.clone();
    not_e2ee.media_encryption = "none".to_string();
    cases.push(("media_encryption", not_e2ee));
    let mut bad_issued = valid.clone();
    bad_issued.issued_at = "not-a-time".to_string();
    cases.push(("issued_at", bad_issued));
    let mut short_key = valid.clone();
    short_key.receivers[0].current_key.as_mut().unwrap().key = base64_encode_std(&[1u8; 16]);
    cases.push(("16-byte key", short_key));
    let mut upper_identity = valid.clone();
    upper_identity.receivers[0].publisher_identity = peer.to_uppercase();
    cases.push(("identity format", upper_identity));
    let mut unsafe_generation = valid.clone();
    let key = unsafe_generation.receivers[0].current_key.as_mut().unwrap();
    key.key_generation = 9_007_199_254_740_992;
    key.key_index = 0;
    cases.push(("generation above 2^53-1", unsafe_generation));
    let mut too_many = valid.clone();
    too_many.receivers = (0..65)
        .map(|n| RTCMediaKeyReceiver {
            publication_id: None,
            publisher_identity: format!("{n:032x}"),
            keys: None,
            current_key: Some(generation_key(&format!("{n:032x}"), 1)),
        })
        .collect();
    cases.push(("65 receivers", too_many));

    for (label, resource) in cases {
        let secret = resource
            .receivers
            .first()
            .and_then(|r| r.current_key.as_ref())
            .map(|k| k.key.clone())
            .unwrap_or_default();
        let h = MediaKeyHarness::new(Ok(resource), None);
        let err = h.controller.refresh().expect_err(label);
        assert_eq!(err.error_type, "sdk.rtc_encryption", "{label}");
        assert_eq!(err.raw_code, "resource_state_invalid", "{label}");
        assert!(!err.retryable, "{label}");
        assert!(h.sink.ops().is_empty(), "{label}: zero installs");
        if !secret.is_empty() {
            assert!(!format!("{err} {err:?}").contains(&secret), "{label}: no key bytes in errors");
        }
    }
}

#[test]
fn media_key_controller_legacy_epochs_install_receivers_then_reversed_sender() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    // issued_at 00:00:10 -> current epoch floor(issued_ms / 30000) = 63115200 (key_index 0).
    let epoch = 63_115_200i64;
    let entries = |identity: &str| {
        vec![
            RTCMediaKeyEntry {
                epoch,
                key_index: 0,
                starts_at: "2030-01-01T00:00:00Z".to_string(),
                ends_at: "2030-01-01T00:00:30Z".to_string(),
                key: base64_encode_std(&[key_tag(identity, epoch); 32]),
            },
            RTCMediaKeyEntry {
                epoch: epoch + 1,
                key_index: 1,
                starts_at: "2030-01-01T00:00:30Z".to_string(),
                ends_at: "2030-01-01T00:01:00Z".to_string(),
                key: base64_encode_std(&[key_tag(identity, epoch + 1); 32]),
            },
        ]
    };
    let legacy = RTCMediaKeysResource {
        connection_id: E2EE_CONNECTION.to_string(),
        connection_generation: 1,
        media_encryption: "e2ee".to_string(),
        key_model: None,
        root_version: "1".to_string(),
        issued_at: "2030-01-01T00:00:10Z".to_string(),
        expires_at: Some("2030-01-01T00:01:00Z".to_string()),
        sender: Some(RTCMediaKeySender {
            publisher_identity: sender.clone(),
            keys: Some(entries(&sender)),
            current_key: None,
        }),
        receivers: vec![RTCMediaKeyReceiver {
            publication_id: Some("pub_1".to_string()),
            publisher_identity: peer.clone(),
            keys: Some(entries(&peer)),
            current_key: None,
        }],
    };

    let h = MediaKeyHarness::new(Ok(legacy.clone()), None);
    h.controller.refresh().expect("legacy refresh");
    assert_eq!(
        h.sink.ops(),
        vec![
            format!("install:{peer}:0"),
            format!("install:{peer}:1"),
            format!("install:{sender}:1"),
            format!("install:{sender}:0"),
            format!("activate:{sender}:0"),
        ]
    );
    assert_eq!(h.controller.active_sender_key_index(), Some(0));

    let mut wide_window = legacy.clone();
    wide_window.expires_at = Some("2030-01-01T00:01:11Z".to_string());
    let mut wrong_epoch = legacy.clone();
    wrong_epoch.receivers[0].keys.as_mut().unwrap()[0].epoch = epoch - 1;
    let mut no_expiry = legacy;
    no_expiry.expires_at = None;
    for (label, resource) in [
        ("expiry window over 60 s", wide_window),
        ("epoch not current", wrong_epoch),
        ("missing expires_at", no_expiry),
    ] {
        let h = MediaKeyHarness::new(Ok(resource), None);
        let err = h.controller.refresh().expect_err(label);
        assert_eq!(err.error_type, "sdk.rtc_encryption", "{label}");
        assert!(h.sink.ops().is_empty(), "{label}");
    }
}

#[test]
fn media_key_controller_rotation_notice_reads_once_for_a_newer_generation_only() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    let h = MediaKeyHarness::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])), None);
    h.controller.refresh().expect("join");
    assert_eq!(h.reads(), 1);

    let mut ignored: Vec<Vec<u8>> = vec![
        rotation_notice(E2EE_ROOM, &peer, 0, "member_revoked"),
        rotation_notice("room_other", &peer, 9, "member_revoked"),
        rotation_notice(E2EE_ROOM, &peer, 9, "rotated"),
        rotation_notice(E2EE_ROOM, &peer.to_uppercase(), 9, "member_revoked"),
        b"{not json".to_vec(),
        Vec::new(),
        vec![b' '; 513],
    ];
    for body in [
        format!(r#"{{"v":1,"room_id":"{E2EE_ROOM}","publisher_identity":"{peer}","key_generation":9,"reason":"member_revoked","extra":1}}"#),
        format!(r#"{{"v":1,"room_id":"{E2EE_ROOM}","publisher_identity":"{peer}","key_generation":9}}"#),
        format!(r#"{{"v":1,"room_id":"{E2EE_ROOM}","publisher_identity":"{peer}","key_generation":true,"reason":"member_revoked"}}"#),
        format!(r#"{{"v":1,"room_id":"{E2EE_ROOM}","publisher_identity":"{peer}","key_generation":9.5,"reason":"member_revoked"}}"#),
        format!(r#"{{"v":1,"room_id":"{E2EE_ROOM}","publisher_identity":"{peer}","key_generation":"9","reason":"member_revoked"}}"#),
        format!(r#"{{"v":2,"room_id":"{E2EE_ROOM}","publisher_identity":"{peer}","key_generation":9,"reason":"member_revoked"}}"#),
        format!(r#"{{"v":1,"v":1,"room_id":"{E2EE_ROOM}","publisher_identity":"{peer}","key_generation":9,"reason":"member_revoked"}}"#),
    ] {
        ignored.push(body.into_bytes());
    }
    for payload in &ignored {
        h.controller.on_rotation_notice(payload);
    }
    assert_eq!(h.reads(), 1, "invalid or stale notices make zero reads");

    // Peer-origin, lossy or other-topic data never reaches the controller.
    let fresh = rotation_notice(E2EE_ROOM, &peer, 3, "member_revoked");
    h.controller.on_data_received(&fresh, Some(E2EE_ROTATION_TOPIC), true, true);
    h.controller.on_data_received(&fresh, Some(E2EE_ROTATION_TOPIC), false, false);
    h.controller.on_data_received(&fresh, Some("chat"), true, false);
    h.controller.on_data_received(&fresh, None, true, false);
    assert_eq!(h.reads(), 1);

    h.set_response(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 3)])));
    h.controller.on_data_received(&fresh, Some(E2EE_ROTATION_TOPIC), true, false);
    assert_eq!(h.reads(), 2, "a server-origin notice with a newer generation reads once");
    assert_eq!(
        h.sink.ops()[3..],
        [
            format!("install:{peer}:3"),
            format!("install:{sender}:2"),
            format!("activate:{sender}:2"),
        ]
    );

    // The same generation again is a duplicate: zero reads.
    h.controller.on_rotation_notice(&fresh);
    assert_eq!(h.reads(), 2);
    assert!(h.scheduler.delays().is_empty());
}

#[test]
fn media_key_controller_ignores_self_notice_on_subscribe_only_connection() {
    let local = media_identity('d');
    let peer = media_identity('b');
    let h = MediaKeyHarness::new(Ok(generation_resource(None, &[(&peer, 1)])), Some(local.clone()));
    h.controller.refresh().expect("join");
    h.controller.on_rotation_notice(&rotation_notice(E2EE_ROOM, &local, 4, "permission_downgraded"));
    assert_eq!(h.reads(), 1);
    assert_eq!(h.controller.active_sender_key_index(), None);
}

#[test]
fn media_key_controller_coalesces_a_notice_during_an_inflight_refresh() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    // `in_flight_read_generation` is what the blocked in-flight read returns for the peer.
    for (in_flight_read_generation, expected_reads) in [(4, 1), (0, 2)] {
        let h = Arc::new(MediaKeyHarness::new(
            Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])),
            None,
        ));
        h.set_gate(false);
        let joining = Arc::clone(&h);
        let join = thread::spawn(move || joining.controller.refresh());
        while h.reads() == 0 {
            thread::yield_now();
        }
        // In flight: the notice is queued, not read.
        h.controller
            .on_rotation_notice(&rotation_notice(E2EE_ROOM, &peer, 4, "publisher_joined"));
        assert_eq!(h.reads(), 1);
        h.set_response(Ok(generation_resource(
            Some((&sender, 2)),
            &[(&peer, in_flight_read_generation)],
        )));
        h.set_gate(true);
        join.join().expect("join thread").expect("refresh");
        // A notice the in-flight read already satisfied needs no trailing read; otherwise one runs.
        assert_eq!(h.reads(), expected_reads, "generation {in_flight_read_generation}");
        assert!(h.sink.ops().contains(&format!("install:{peer}:{in_flight_read_generation}")));
    }
}

#[test]
fn media_key_controller_backs_off_one_shot_then_reports_once_and_never_polls() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    let h = MediaKeyHarness::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])), None);
    h.controller.refresh().expect("join");
    assert!(h.scheduler.delays().is_empty(), "a successful refresh schedules nothing");

    h.set_response(Err(rate_limited_error()));
    h.controller
        .on_rotation_notice(&rotation_notice(E2EE_ROOM, &peer, 1, "member_revoked"));
    assert_eq!(h.reads(), 2);
    while h.scheduler.fire_next() {}
    assert_eq!(
        h.scheduler.delays(),
        [1, 2, 4, 8, 16].map(Duration::from_secs).to_vec(),
        "1 + 5 bounded one-shot retries"
    );
    assert_eq!(h.reads(), 7);
    assert_eq!(h.failures(), 1, "failed is called once after the retries");
    assert_eq!(h.failures.lock().unwrap()[0].error_type, "sdk.http_rate_limited");
    assert_eq!(h.sink.ops().len(), 3, "installed keys stay, nothing is removed");

    // Reconnected resets the backoff and reads once.
    h.controller.on_reconnected();
    assert_eq!(h.reads(), 8);
    assert_eq!(h.scheduler.pending_count(), 1);
    h.controller.dispose();
    while h.scheduler.fire_next() {}
    assert_eq!(h.reads(), 8, "dispose cancels the pending retry");
    assert_eq!(h.failures(), 1);

    // A non-retryable failure reports once with no retry.
    let denied = MediaKeyHarness::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])), None);
    denied.controller.refresh().expect("join");
    denied.set_response(Err(OneSayError::response_invalid("denied", Some(403), None)));
    denied
        .controller
        .on_rotation_notice(&rotation_notice(E2EE_ROOM, &peer, 1, "member_revoked"));
    assert_eq!(denied.reads(), 2);
    assert_eq!(denied.failures(), 1);
    assert!(denied.scheduler.delays().is_empty());

    // A successful background refresh schedules nothing either.
    let healthy = MediaKeyHarness::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])), None);
    healthy.controller.refresh().expect("join");
    healthy.set_response(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 1)])));
    healthy
        .controller
        .on_rotation_notice(&rotation_notice(E2EE_ROOM, &peer, 1, "member_revoked"));
    assert_eq!(healthy.reads(), 2);
    assert!(healthy.scheduler.delays().is_empty());
    assert_eq!(healthy.scheduler.pending_count(), 0);
}

#[test]
fn media_key_controller_self_heals_on_unknown_track_and_encryption_error() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    let h = MediaKeyHarness::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)])), None);
    h.controller.refresh().expect("join");

    h.controller.on_track_subscribed(&peer);
    h.controller.on_track_subscribed("not-a-media-identity");
    assert_eq!(h.reads(), 1, "a known publisher or a foreign identity needs no read");

    h.controller.on_track_subscribed(&media_identity('e'));
    assert_eq!(h.reads(), 2, "an unknown publisher self-heals at once");
    h.controller.on_encryption_error(Some(&peer));
    assert_eq!(h.reads(), 2, "a second self-heal without progress waits one backoff step");
    assert_eq!(h.scheduler.delays(), vec![Duration::from_secs(1)]);
    assert!(h.scheduler.fire_next());
    assert_eq!(h.reads(), 3);
}

#[test]
fn server_rotation_notice_filter_requires_server_origin_reliable_topic_and_size() {
    let payload = b"{}";
    assert!(is_server_rotation_notice(payload, Some(E2EE_ROTATION_TOPIC), true, false));
    assert!(!is_server_rotation_notice(payload, Some(E2EE_ROTATION_TOPIC), true, true), "peer origin");
    assert!(!is_server_rotation_notice(payload, Some(E2EE_ROTATION_TOPIC), false, false), "lossy");
    assert!(!is_server_rotation_notice(payload, Some("onesay.e2ee.rotate2"), true, false));
    assert!(!is_server_rotation_notice(payload, None, true, false));
    assert!(!is_server_rotation_notice(b"", Some(E2EE_ROTATION_TOPIC), true, false));
    let max = vec![b' '; E2EE_MAX_ROTATION_NOTICE_BYTES];
    assert!(is_server_rotation_notice(&max, Some(E2EE_ROTATION_TOPIC), true, false));
    let over = vec![b' '; E2EE_MAX_ROTATION_NOTICE_BYTES + 1];
    assert!(!is_server_rotation_notice(&over, Some(E2EE_ROTATION_TOPIC), true, false));
    assert_eq!(E2EE_ROTATION_TOPIC, "onesay.e2ee.rotate");
    assert_eq!(E2EE_KEYRING_SIZE, 16);
    assert_eq!(E2EE_MAX_RECEIVERS, 64);
    assert_eq!(E2EE_MAX_BACKOFF_RETRIES, 5);
    assert_eq!(
        E2EE_REFRESH_BACKOFF,
        [1, 2, 4, 8, 16, 30].map(Duration::from_secs)
    );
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
    assert_eq!(profile.key_derivation_algorithm.upstream_variant(), "HKDF");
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
fn media_key_controller_default_runtime_reads_on_a_thread_and_dispose_cancels_the_retry() {
    let sender = media_identity('a');
    let peer = media_identity('b');
    let reads = Arc::new(AtomicUsize::new(0));
    let response = Arc::new(Mutex::new(Ok(generation_resource(Some((&sender, 2)), &[(&peer, 0)]))));
    let failures = Arc::new(AtomicUsize::new(0));
    let sink = Arc::new(RecordingMediaKeySink::default());

    let read_count = Arc::clone(&reads);
    let read_response = Arc::clone(&response);
    let read: MediaKeysReader = Arc::new(move || {
        read_count.fetch_add(1, Ordering::SeqCst);
        read_response.lock().unwrap().clone()
    });
    let mut config = MediaKeyControllerConfig::with_reader(
        E2EE_CONNECTION,
        E2EE_ROOM,
        1,
        read,
        Arc::clone(&sink) as Arc<dyn MediaKeySink>,
    );
    let failed = Arc::clone(&failures);
    config.failed = Some(Arc::new(move |_| {
        failed.fetch_add(1, Ordering::SeqCst);
    }));
    let controller = OneSayMediaKeyController::new(config).expect("controller");
    controller.refresh().expect("join");
    assert_eq!(reads.load(Ordering::SeqCst), 1);

    *response.lock().unwrap() = Err(rate_limited_error());
    controller.on_rotation_notice(&rotation_notice(E2EE_ROOM, &peer, 1, "member_revoked"));
    let started = Instant::now();
    while reads.load(Ordering::SeqCst) < 2 && started.elapsed() < Duration::from_secs(10) {
        thread::yield_now();
    }
    assert_eq!(reads.load(Ordering::SeqCst), 2, "the notice read runs off the caller's thread");

    // The failed read arms one 1 s one-shot retry; dispose cancels it before it fires.
    controller.dispose();
    thread::sleep(Duration::from_millis(1500));
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    assert!(controller.is_disposed());
    assert!(controller.refresh().is_err(), "a disposed controller refuses refresh");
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
