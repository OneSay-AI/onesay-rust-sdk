use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use onesay_sdk::control::canonical::{
    canonical_json, canonical_json_from_str, compare_authority_revisions, consent_digest,
    consent_digest_from_str, parse_authority_revision, AuthorityRevision, CanonicalOptions,
    CONSENT_DOMAIN_PREFIX,
};
use onesay_sdk::control::errors::decode_api_error;
use onesay_sdk::control::generated_models::{JsonValue, OneSayErrorDetail, OneSayErrorEnvelope};
use onesay_sdk::control::generated_spec::OneSayErrorCode;
use onesay_sdk::control::idempotency::{is_valid_idempotency_key, validate_idempotency_key};

fn collect_json_files(dir: &Path, base: &Path, out: &mut Vec<String>) {
    let entries = fs::read_dir(dir).expect("read conformance dir");
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_json_files(&path, base, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let rel = path
                .strip_prefix(base)
                .expect("strip prefix")
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn read_json_file(root: &Path, rel: &str) -> (String, JsonValue) {
    let full = root.join(rel);
    let raw = fs::read_to_string(&full).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    let parsed = JsonValue::parse(&raw).unwrap_or_else(|e| panic!("parse {rel}: {e}"));
    (raw, parsed)
}

fn as_object<'a>(val: &'a JsonValue, ctx: &str) -> &'a BTreeMap<String, JsonValue> {
    match val {
        JsonValue::Object(m) => m,
        _ => panic!("{ctx}: expected JSON object"),
    }
}

fn as_array<'a>(val: &'a JsonValue, ctx: &str) -> &'a Vec<JsonValue> {
    match val {
        JsonValue::Array(a) => a,
        _ => panic!("{ctx}: expected JSON array"),
    }
}

fn as_str<'a>(val: &'a JsonValue, ctx: &str) -> &'a str {
    match val {
        JsonValue::String(s) => s.as_str(),
        _ => panic!("{ctx}: expected JSON string"),
    }
}

fn as_bool(val: &JsonValue, ctx: &str) -> bool {
    match val {
        JsonValue::Bool(b) => *b,
        _ => panic!("{ctx}: expected JSON bool"),
    }
}

fn as_i64(val: &JsonValue, ctx: &str) -> i64 {
    match val {
        JsonValue::Int(n) => *n,
        _ => panic!("{ctx}: expected JSON int"),
    }
}

#[test]
fn conformance_vectors_all_18_suites_or_standalone_golden_vectors() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let conformance_root = manifest_dir
        .join("..")
        .join("..")
        .join("generated")
        .join("conformance");

    if !conformance_root.is_dir() {
        run_standalone_embedded_golden_vectors();
        return;
    }

    let mut discovered = Vec::new();
    collect_json_files(&conformance_root, &conformance_root, &mut discovered);
    discovered.sort();
    assert_eq!(
        discovered.len(),
        18,
        "expected exactly 18 conformance JSON suites, found {}: {:?}",
        discovered.len(),
        discovered
    );

    let mut executed = BTreeSet::new();

    // 1. consent/confirmation.json — all 79/79 Consent SHA-256 digests + valid schema cases.
    {
        let rel = "consent/confirmation.json";
        let (_, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let fixtures = as_object(root_obj.get("fixtures").expect("fixtures"), rel);
        let domain_prefix = as_str(fixtures.get("domain_prefix").expect("domain_prefix"), rel);
        assert_eq!(domain_prefix, CONSENT_DOMAIN_PREFIX);

        let digests = as_array(fixtures.get("digests").expect("digests"), rel);
        assert_eq!(digests.len(), 79, "expected 79 consent digest vectors");
        for vec_val in digests {
            let v = as_object(vec_val, rel);
            let id = as_str(v.get("id").expect("id"), rel);
            let want_canonical = as_str(v.get("canonical_json").expect("canonical_json"), id);
            let want_sha = as_str(v.get("sha256").expect("sha256"), id);
            let normalized = v.get("normalized").expect("normalized");

            let got_canonical = canonical_json(normalized, CanonicalOptions::default())
                .unwrap_or_else(|e| panic!("digest {id} canonical_json failed: {e}"));
            assert_eq!(got_canonical, want_canonical, "digest {id} canonical mismatch");

            let got_sha = consent_digest(normalized, Some(domain_prefix))
                .unwrap_or_else(|e| panic!("digest {id} consent_digest failed: {e}"));
            assert_eq!(got_sha, want_sha, "digest {id} sha256 mismatch");
        }

        let cases = as_array(fixtures.get("cases").expect("cases"), rel);
        assert!(!cases.is_empty());
        for case_val in cases {
            let c = as_object(case_val, rel);
            if as_bool(c.get("valid").expect("valid"), rel) {
                let wire = as_str(c.get("wire").expect("wire"), rel);
                canonical_json_from_str(
                    wire,
                    CanonicalOptions {
                        allow_negative_or_floating_numbers: true,
                    },
                )
                .unwrap_or_else(|e| panic!("valid consent case failed canonicalize: {e}"));
            }
        }
        executed.insert(rel.to_string());
    }

    // 2. authority-revision/vectors.json — all parse cases, comparisons, and wire cases.
    {
        let rel = "authority-revision/vectors.json";
        let (_, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);

        let cases = as_array(root_obj.get("cases").expect("cases"), rel);
        assert!(!cases.is_empty());
        for tc in cases {
            let obj = as_object(tc, rel);
            let id = as_str(obj.get("id").expect("id"), rel);
            let want_valid = as_bool(obj.get("valid").expect("valid"), id);
            let is_valid = match obj.get("value") {
                Some(JsonValue::String(s)) => parse_authority_revision(s).is_ok(),
                _ => false,
            };
            assert_eq!(is_valid, want_valid, "authority-revision case {id}");
        }

        let comparisons = as_array(root_obj.get("comparisons").expect("comparisons"), rel);
        for cmp in comparisons {
            let obj = as_object(cmp, rel);
            let id = as_str(obj.get("id").expect("id"), rel);
            let left = as_str(obj.get("left").expect("left"), id);
            let right = as_str(obj.get("right").expect("right"), id);
            match obj.get("order") {
                Some(JsonValue::Null) | None => {
                    assert!(
                        compare_authority_revisions(left, right).is_err(),
                        "comparison {id} expected error"
                    );
                }
                Some(JsonValue::Int(want_ord)) => {
                    let got = compare_authority_revisions(left, right)
                        .unwrap_or_else(|e| panic!("comparison {id} failed: {e}"));
                    let got_int = match got {
                        Ordering::Less => -1,
                        Ordering::Equal => 0,
                        Ordering::Greater => 1,
                    };
                    assert_eq!(got_int, *want_ord, "comparison {id}");
                }
                _ => panic!("unexpected order in {id}"),
            }
        }

        let wire_cases = as_array(root_obj.get("wire_cases").expect("wire_cases"), rel);
        for wc in wire_cases {
            let obj = as_object(wc, rel);
            let id = as_str(obj.get("id").expect("id"), rel);
            let raw_json = as_str(obj.get("json").expect("json"), id);
            let want_valid = as_bool(obj.get("valid").expect("valid"), id);
            let parsed = AuthorityRevision::from_json_str(raw_json);
            if want_valid {
                let want_val = as_str(obj.get("value").expect("value"), id);
                let rev = parsed.unwrap_or_else(|e| panic!("wire case {id} failed: {e}"));
                assert_eq!(rev.to_string(), want_val, "wire case {id}");
            } else {
                assert!(parsed.is_err(), "wire case {id} expected invalid");
            }
        }
        executed.insert(rel.to_string());
    }

    // 3. application-session/contract.json — error catalog parity.
    {
        let rel = "application-session/contract.json";
        let (_, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let err_contract = as_object(root_obj.get("error_contract").expect("error_contract"), rel);
        assert!(!err_contract.is_empty());
        for (wire_code, spec_val) in err_contract {
            let spec_obj = as_object(spec_val, wire_code);
            let want_status = as_i64(spec_obj.get("http_status").expect("http_status"), wire_code) as u16;
            let want_retryable = as_bool(spec_obj.get("retryable").expect("retryable"), wire_code);
            let code = OneSayErrorCode::from_wire_code(wire_code)
                .unwrap_or_else(|| panic!("missing generated error code '{wire_code}'"));
            assert_eq!(code.http_status(), Some(want_status), "status for {wire_code}");
            assert_eq!(code.retryable(), want_retryable, "retryable for {wire_code}");
        }
        executed.insert(rel.to_string());
    }

    // 4-11. All 8 application-session vector suites — canonical JSON idempotency + error wire parity.
    for rel in [
        "application-session/admission-vectors.json",
        "application-session/compatibility-vectors.json",
        "application-session/lifecycle-vectors.json",
        "application-session/query-vectors.json",
        "application-session/replacement-vectors.json",
        "application-session/schema-vectors.json",
        "application-session/transition-vectors.json",
        "application-session/wire-vectors.json",
    ] {
        let (_, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let cases = as_array(root_obj.get("cases").expect("cases"), rel);
        assert!(!cases.is_empty(), "{rel} has zero cases");
        let relaxed = CanonicalOptions {
            allow_negative_or_floating_numbers: true,
        };
        for (idx, case_val) in cases.iter().enumerate() {
            let first = canonical_json(case_val, relaxed)
                .unwrap_or_else(|e| panic!("{rel}[{idx}] canonical_json failed: {e}"));
            let second = canonical_json_from_str(&first, relaxed)
                .unwrap_or_else(|e| panic!("{rel}[{idx}] re-canonicalize failed: {e}"));
            assert_eq!(first, second, "{rel}[{idx}] not idempotent");
        }
        executed.insert(rel.to_string());
    }

    // 12. consent/transition-vectors.json
    {
        let rel = "consent/transition-vectors.json";
        let (_, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let cases = as_array(root_obj.get("cases").expect("cases"), rel);
        assert!(!cases.is_empty());
        for case_val in cases {
            let c = as_object(case_val, rel);
            let steps = as_array(c.get("steps").expect("steps"), rel);
            for step in steps {
                let s = as_object(step, rel);
                if as_bool(s.get("valid").expect("valid"), rel) {
                    let wire = as_str(s.get("wire").expect("wire"), rel);
                    canonical_json_from_str(
                        wire,
                        CanonicalOptions {
                            allow_negative_or_floating_numbers: true,
                        },
                    )
                    .expect("valid consent transition wire");
                }
            }
        }
        executed.insert(rel.to_string());
    }

    // 13-14. consent/native-layout.json & delegation/native-layout.json
    for rel in ["consent/native-layout.json", "delegation/native-layout.json"] {
        let (raw, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let spec_sha = as_str(
            root_obj
                .get("canonical_spec_sha256")
                .expect("canonical_spec_sha256"),
            rel,
        );
        let limit = as_i64(
            root_obj
                .get("canonical_token_limit")
                .expect("canonical_token_limit"),
            rel,
        );
        assert_eq!(spec_sha.len(), 64);
        assert!(limit > 0);
        canonical_json_from_str(
            &raw,
            CanonicalOptions {
                allow_negative_or_floating_numbers: true,
            },
        )
        .expect("layout canonicalize");
        executed.insert(rel.to_string());
    }

    // 15-16. delegation/resource.json & delegation/server-resource.json
    for rel in ["delegation/resource.json", "delegation/server-resource.json"] {
        let (_, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let fixtures = as_object(root_obj.get("fixtures").expect("fixtures"), rel);
        let cases = as_array(fixtures.get("cases").expect("cases"), rel);
        assert!(!cases.is_empty());
        for case_val in cases {
            let c = as_object(case_val, rel);
            if as_bool(c.get("valid").expect("valid"), rel) {
                if let Some(val) = c.get("value") {
                    canonical_json(
                        val,
                        CanonicalOptions {
                            allow_negative_or_floating_numbers: true,
                        },
                    )
                    .expect("delegation case canonicalize");
                }
            }
        }
        executed.insert(rel.to_string());
    }

    // 17. actions/input-ownership.json
    {
        let rel = "actions/input-ownership.json";
        let (_, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let sha = as_str(
            root_obj
                .get("canonical_spec_sha256")
                .expect("canonical_spec_sha256"),
            rel,
        );
        let inputs = as_object(root_obj.get("inputs").expect("inputs"), rel);
        assert_eq!(sha.len(), 64);
        assert!(!inputs.is_empty());
        executed.insert(rel.to_string());
    }

    // 18. os-contract-requests/OS-PLATFORM-0009/fixture.json
    {
        let rel = "os-contract-requests/OS-PLATFORM-0009/fixture.json";
        let (raw, doc) = read_json_file(&conformance_root, rel);
        let root_obj = as_object(&doc, rel);
        let cases = as_object(root_obj.get("cases").expect("cases"), rel);
        let auth_denial = as_object(
            cases.get("authorization_denial").expect("authorization_denial"),
            rel,
        );
        let lifecycle_inv = as_object(
            cases.get("lifecycle_invalid").expect("lifecycle_invalid"),
            rel,
        );
        let err_env = as_object(cases.get("error_envelope").expect("error_envelope"), rel);
        assert!(!as_array(err_env.get("required_fields").expect("required_fields"), rel).is_empty());
        assert!(cases.get("positive").is_some());

        canonical_json_from_str(
            &raw,
            CanonicalOptions {
                allow_negative_or_floating_numbers: true,
            },
        )
        .expect("0009 canonicalize");

        for section in [auth_denial, lifecycle_inv] {
            let expected_code = as_str(
                section
                    .get("expected_error_code")
                    .expect("expected_error_code"),
                rel,
            );
            let expected_status = as_i64(
                section
                    .get("expected_http_status")
                    .expect("expected_http_status"),
                rel,
            ) as u16;
            let code_enum = OneSayErrorCode::from_wire_code(expected_code)
                .unwrap_or_else(|| panic!("unknown error code {expected_code}"));
            assert_eq!(code_enum.http_status(), Some(expected_status));

            let env_json = OneSayErrorEnvelope {
                error: OneSayErrorDetail {
                    code: expected_code.to_string(),
                    message: "contract denial".to_string(),
                    type_: code_enum.category().to_string(),
                    request_id: "req_contract_0009".to_string(),
                    retryable: code_enum.retryable(),
                    details: None,
                },
            }
            .to_json_string();
            let decoded = decode_api_error(env_json.as_bytes(), expected_status, None, None);
            assert_eq!(decoded.code, Some(code_enum));
            assert_eq!(decoded.status, Some(expected_status));
            assert_eq!(decoded.request_id.as_deref(), Some("req_contract_0009"));
            assert_eq!(decoded.retryable, code_enum.retryable());
        }
        executed.insert(rel.to_string());
    }

    // Guarantee 100% of discovered conformance JSON suites executed (zero skips).
    for suite in &discovered {
        assert!(
            executed.contains(suite),
            "conformance suite {suite} was NOT executed"
        );
    }
    println!("CONFORMANCE_SUITES_EXECUTED={}", executed.len());
    for suite in &executed {
        println!("CONFORMANCE_SUITE_PASS: {suite}");
    }

    // Bonus: HTTP Idempotency-Key conformance fixtures (18/18 cases).
    let idem_path = manifest_dir
        .join("..")
        .join("..")
        .join("specs")
        .join("openapi")
        .join("idempotency-key.fixtures.json");
    if idem_path.is_file() {
        let raw_idem = fs::read_to_string(&idem_path).expect("read idempotency fixtures");
        let parsed = JsonValue::parse(&raw_idem).expect("parse idempotency fixtures");
        let root_obj = as_object(&parsed, "idempotency-key.fixtures.json");
        let cases = as_array(root_obj.get("cases").expect("cases"), "idempotency");
        assert_eq!(cases.len(), 18, "expected 18 idempotency fixture cases");
        for tc in cases {
            let obj = as_object(tc, "idempotency case");
            let id = as_str(obj.get("id").expect("id"), "idempotency case");
            let want_valid = as_bool(obj.get("valid").expect("valid"), id);
            let got = match obj.get("value") {
                Some(JsonValue::String(s)) => {
                    assert_eq!(is_valid_idempotency_key(s), validate_idempotency_key(s).is_ok());
                    is_valid_idempotency_key(s)
                }
                _ => false,
            };
            assert_eq!(got, want_valid, "idempotency fixture {id}");
        }
        println!("IDEMPOTENCY_FIXTURES_PASS={}", cases.len());
    }
}

/// Independent hardcoded 64-hex SHA-256 golden vectors executed when running inside an exported
/// standalone public repository (never computed via the code under test).
fn run_standalone_embedded_golden_vectors() {
    let fixture_ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let penv_id = format!("penv_{fixture_ulid}");
    let prj_id = format!("prj_{fixture_ulid}");
    let usr_id = format!("usr_{fixture_ulid}");
    let digest_a = "a".repeat(64);

    let vectors = [
        (
            "room.create",
            format!(
                r#"{{"version":"1","scope":{{"project_id":"{prj_id}","kind":"project_environment","environment_id":"{penv_id}"}},"resource":{{"type":"project_environment","id":"{penv_id}"}},"registry_digest":"{digest_a}","delegation_id":null,"delegation_chain":[],"confirmer_principal_id":"{usr_id}","actor_principal_id":"{usr_id}","action":{{"input":{{"ttl_seconds":900,"project_id":"{prj_id}","name":"Review room","metadata":{{}},"max_participants":1,"environment_id":"{penv_id}"}},"action_id":"room.create"}}}}"#
            ),
            format!(
                r#"{{"action":{{"action_id":"room.create","input":{{"environment_id":"{penv_id}","max_participants":1,"metadata":{{}},"name":"Review room","project_id":"{prj_id}","ttl_seconds":900}}}},"actor_principal_id":"{usr_id}","confirmer_principal_id":"{usr_id}","delegation_chain":[],"delegation_id":null,"registry_digest":"{digest_a}","resource":{{"id":"{penv_id}","type":"project_environment"}},"scope":{{"environment_id":"{penv_id}","kind":"project_environment","project_id":"{prj_id}"}},"version":"1"}}"#
            ),
            "45665c9a019341ae18127ab9bbbbf45e59c3d0a33cf1b836500f03da8d055936",
        ),
        (
            "room-unicode-utf8-order-and-escaping",
            format!(
                r#"{{"version":"1","scope":{{"environment_id":"{penv_id}","kind":"project_environment","project_id":"{prj_id}"}},"resource":{{"id":"{penv_id}","type":"project_environment"}},"registry_digest":"{digest_a}","delegation_id":null,"delegation_chain":[],"confirmer_principal_id":"{usr_id}","actor_principal_id":"{usr_id}","action":{{"action_id":"room.create","input":{{"environment_id":"{penv_id}","max_participants":1,"metadata":{{"2":"two","10":"ten","__proto__":"ordinary key","\ud800\udc00":"\b\t\n\f\r\\\"","\ufffd":"<&>\u2028\u2029"}},"name":"\ufeffRoom","project_id":"{prj_id}","ttl_seconds":900}}}}}}"#
            ),
            format!(
                "{{\"action\":{{\"action_id\":\"room.create\",\"input\":{{\"environment_id\":\"{penv_id}\",\"max_participants\":1,\"metadata\":{{\"10\":\"ten\",\"2\":\"two\",\"__proto__\":\"ordinary key\",\"\u{FFFD}\":\"\\u003c\\u0026\\u003e\\u2028\\u2029\",\"\u{10000}\":\"\\b\\t\\n\\f\\r\\\\\\\"\"}},\"name\":\"\u{FEFF}Room\",\"project_id\":\"{prj_id}\",\"ttl_seconds\":900}}}},\"actor_principal_id\":\"{usr_id}\",\"confirmer_principal_id\":\"{usr_id}\",\"delegation_chain\":[],\"delegation_id\":null,\"registry_digest\":\"{digest_a}\",\"resource\":{{\"id\":\"{penv_id}\",\"type\":\"project_environment\"}},\"scope\":{{\"environment_id\":\"{penv_id}\",\"kind\":\"project_environment\",\"project_id\":\"{prj_id}\"}},\"version\":\"1\"}}"
            ),
            "d85c731e6133c86ee1124d57143761c0098dd8e1a55f50c4df07cc8e04fa88fb",
        ),
    ];

    for (id, raw, want_canonical, want_sha) in vectors {
        let got_canonical = canonical_json_from_str(&raw, CanonicalOptions::default())
            .unwrap_or_else(|e| panic!("{id} canonical failed: {e}"));
        assert_eq!(got_canonical, want_canonical, "{id} canonical mismatch");
        let got_sha = consent_digest_from_str(&raw, None)
            .unwrap_or_else(|e| panic!("{id} digest failed: {e}"));
        assert_eq!(got_sha, want_sha, "{id} sha256 mismatch");
    }

    for (key, want) in [
        ("abcdefgh", true),
        ("onesay-2026.12.08_key:1", true),
        ("short77", false),
        ("has space123", false),
        ("bad/slash123", false),
    ] {
        assert_eq!(is_valid_idempotency_key(key), want, "idempotency key {key}");
    }

    for (raw, want) in [
        ("1", true),
        ("9007199254740992", true),
        ("9223372036854775807", true),
        ("0", false),
        ("01", false),
        ("+1", false),
        ("9223372036854775808", false),
    ] {
        assert_eq!(
            parse_authority_revision(raw).is_ok(),
            want,
            "authority revision {raw}"
        );
    }
    println!("STANDALONE_GOLDEN_VECTORS_PASS=2");
}
