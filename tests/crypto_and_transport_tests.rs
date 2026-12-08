use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use onesay_sdk::control::errors::parse_retry_after_ms;
use onesay_sdk::control::transport::{HttpRequest, HttpTransport, StdHttpTransport};
use onesay_sdk::crypto::{
    base64_decode_std, base64_decode_url, base64_encode_std, base64_encode_url_nopad,
    constant_time_eq, hex_encode_lower, hkdf_sha256, hmac_sha256, parse_http_date_unix_secs,
    parse_rfc3339_utc, sha256_hex, zeroize_vec, UnixTimestamp,
};

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

#[test]
fn sha256_matches_nist_fips_180_4_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn hmac_sha256_matches_rfc_4231_vectors() {
    // Test Case 1
    let k1 = vec![0x0bu8; 20];
    assert_eq!(
        hex_encode_lower(&hmac_sha256(&k1, b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );

    // Test Case 2
    assert_eq!(
        hex_encode_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // Test Case 3
    let k3 = vec![0xaau8; 20];
    let d3 = vec![0xddu8; 50];
    assert_eq!(
        hex_encode_lower(&hmac_sha256(&k3, &d3)),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );

    // Test Case 4
    let k4 = hex_to_bytes("0102030405060708090a0b0c0d0e0f10111213141516171819");
    let d4 = vec![0xcdu8; 50];
    assert_eq!(
        hex_encode_lower(&hmac_sha256(&k4, &d4)),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
    );

    // Test Case 6 (key > block size 64 bytes)
    let k6 = vec![0xaau8; 131];
    assert_eq!(
        hex_encode_lower(&hmac_sha256(
            &k6,
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    // Test Case 7 (key > block size + long data)
    assert_eq!(
        hex_encode_lower(&hmac_sha256(
            &k6,
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
        )),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );
}

#[test]
fn hkdf_sha256_matches_rfc_5869_vectors() {
    // Test Case 1 (basic)
    let ikm1 = hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt1 = hex_to_bytes("000102030405060708090a0b0c");
    let info1 = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9");
    let okm1 = hkdf_sha256(&ikm1, &salt1, &info1, 42).expect("case 1");
    assert_eq!(
        hex_encode_lower(&okm1),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );

    // Test Case 2 (longer inputs/outputs)
    let ikm2 = hex_to_bytes(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
         404142434445464748494a4b4c4d4e4f",
    );
    let salt2 = hex_to_bytes(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
         808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
         a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
    );
    let info2 = hex_to_bytes(
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
         d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef\
         f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    );
    let okm2 = hkdf_sha256(&ikm2, &salt2, &info2, 82).expect("case 2");
    assert_eq!(
        hex_encode_lower(&okm2),
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
         59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
         cc30c58179ec3e87c14c01d5c1f3434f1d87"
    );

    // Test Case 3 (zero-length salt & info)
    let okm3 = hkdf_sha256(&ikm1, &[], &[], 42).expect("case 3");
    assert_eq!(
        hex_encode_lower(&okm3),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );

    assert!(hkdf_sha256(&[], &[], &[], 32).is_err());
    assert!(hkdf_sha256(&ikm1, &[], &[], 0).is_err());
    assert!(hkdf_sha256(&ikm1, &[], &[], 255 * 32 + 1).is_err());
}

#[test]
fn constant_time_base64_and_timestamp_utilities() {
    assert!(constant_time_eq(b"onesay-secret", b"onesay-secret"));
    assert!(!constant_time_eq(b"onesay-secret", b"onesay-secrex"));
    assert!(!constant_time_eq(b"short", b"longer"));

    let mut scratch = b"sensitive-buffer".to_vec();
    zeroize_vec(&mut scratch);
    assert!(scratch.is_empty());

    for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", &[0, 255, 128, 63]] {
        let enc_std = base64_encode_std(sample);
        assert_eq!(base64_decode_std(&enc_std).expect("std decode"), sample);
        let enc_url = base64_encode_url_nopad(sample);
        assert_eq!(base64_decode_url(&enc_url).expect("url decode"), sample);
    }
    assert!(base64_decode_std("not!valid!base64").is_err());
    assert!(base64_decode_std("abc=def=").is_err());
    assert!(base64_decode_std("AB==").is_err()); // non-canonical trailing bits

    // RFC 3339 parser handles leap day, fractional seconds, and numeric offsets.
    let ts_utc = parse_rfc3339_utc("2024-02-29T12:34:56.5Z").expect("leap day");
    assert_eq!(ts_utc.nanos, 500_000_000);
    let ts_off = parse_rfc3339_utc("2024-02-29T20:34:56.500000000+08:00").expect("offset");
    assert_eq!(ts_utc, ts_off);
    assert!(parse_rfc3339_utc("2023-02-29T00:00:00Z").is_err());
    assert!(parse_rfc3339_utc("not-a-timestamp").is_err());

    // Retry-After parsing (delta-seconds and IMF-fixdate).
    assert_eq!(parse_retry_after_ms("1.5", 1_700_000_000), Some(1500));
    assert_eq!(parse_retry_after_ms("999999", 1_700_000_000), Some(86_400_000));
    // Wed, 21 Oct 2015 07:28:00 GMT == 1445412480
    assert_eq!(
        parse_retry_after_ms("Wed, 21 Oct 2015 07:28:00 GMT", 1_445_412_470),
        Some(10_000)
    );
    assert_eq!(
        parse_retry_after_ms("Wed, 21 Oct 2015 07:28:00 GMT", 1_445_412_500),
        Some(0)
    );
}

fn spawn_one_shot_http_server(raw_response: Vec<u8>) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut req_head = String::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            req_head.push_str(&line);
            if line == "\r\n" || line == "\n" {
                break;
            }
        }
        if content_len > 0 {
            let mut body_buf = vec![0u8; content_len];
            let _ = reader.read_exact(&mut body_buf);
        }
        let _ = stream.write_all(&raw_response);
        let _ = stream.flush();
        req_head
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[test]
fn std_http_transport_handles_content_length_chunked_204_redirects_limits_and_schemes() {
    let transport = StdHttpTransport::new();

    // 1. Content-Length success.
    let (url_ok, h_ok) = spawn_one_shot_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-OneSay-Request-ID: req_loop_1\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_vec(),
    );
    let resp = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_ok}/v1/test"),
            headers: vec![("Accept".to_string(), "application/json".to_string())],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
        })
        .expect("loopback 200");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("X-ONESAY-REQUEST-ID"), Some("req_loop_1"));
    assert_eq!(resp.header("content-type"), Some("application/json"));
    assert_eq!(resp.body, br#"{"ok":true}"#);
    assert!(h_ok.join().expect("join").starts_with("GET /v1/test HTTP/1.1"));

    // 2. Transfer-Encoding: chunked success (with chunk extension & trailer).
    let (url_chunked, h_chunked) = spawn_one_shot_http_server(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n".to_vec(),
    );
    let resp_chunked = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_chunked}/chunked"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
        })
        .expect("chunked 200");
    assert_eq!(resp_chunked.body, b"hello world");
    let _ = h_chunked.join();

    // 3. Transfer-Encoding: chunked exceeding max_response_bytes rejected mid-stream.
    let (url_chunk_big, h_chunk_big) = spawn_one_shot_http_server(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n".to_vec(),
    );
    let err_chunk_big = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_chunk_big}/chunked-big"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 8,
        })
        .expect_err("oversized chunked body must fail");
    assert_eq!(err_chunk_big.error_type, "sdk.response_too_large");
    let _ = h_chunk_big.join();

    // 4. Content-Length exceeding max_response_bytes rejected immediately.
    let (url_cl_big, h_cl_big) = spawn_one_shot_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec(),
    );
    let err_cl_big = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_cl_big}/big"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 64,
        })
        .expect_err("oversized Content-Length must fail");
    assert_eq!(err_cl_big.error_type, "sdk.response_too_large");
    let _ = h_cl_big.join();

    // 5. HTTP 204 No Content returns empty body cleanly.
    let (url_204, h_204) = spawn_one_shot_http_server(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
    let resp_204 = transport
        .send(&HttpRequest {
            method: "DELETE".to_string(),
            url: format!("{url_204}/resource"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
        })
        .expect("204 ok");
    assert_eq!(resp_204.status, 204);
    assert!(resp_204.body.is_empty());
    let _ = h_204.join();

    // 6. HTTP 302 & 307 redirects refused with 0 hits to redirect target.
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_listener = TcpListener::bind("127.0.0.1:0").expect("target bind");
    let target_port = target_listener.local_addr().expect("addr").port();
    let target_hits_clone = Arc::clone(&target_hits);
    let _ = target_listener.set_nonblocking(true);
    for (status_code, reason) in [(302u16, "Found"), (307u16, "Temporary Redirect")] {
        let (url_redir, h_redir) = spawn_one_shot_http_server(
            format!(
                "HTTP/1.1 {status_code} {reason}\r\nLocation: http://127.0.0.1:{target_port}/steal\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes(),
        );
        let err_redir = transport
            .send(&HttpRequest {
                method: "POST".to_string(),
                url: format!("{url_redir}/redirect"),
                headers: vec![],
                body: Some(b"{}".to_vec()),
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
            })
            .expect_err("3xx must be refused");
        assert_eq!(err_redir.error_type, "sdk.redirect_refused");
        assert_eq!(err_redir.status, Some(status_code));
        if target_listener.accept().is_ok() {
            target_hits_clone.fetch_add(1, Ordering::SeqCst);
        }
        let _ = h_redir.join();
    }
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);

    // 6b. Close-delimited body exceeding max_response_bytes rejected mid-stream.
    let (url_eof_big, h_eof_big) = spawn_one_shot_http_server(
        b"HTTP/1.1 200 OK\r\n\r\n0123456789abcdef0123456789abcdef".to_vec(),
    );
    let err_eof_big = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_eof_big}/eof-big"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 16,
        })
        .expect_err("oversized close-delimited body must fail");
    assert_eq!(err_eof_big.error_type, "sdk.response_too_large");
    let _ = h_eof_big.join();

    // 6c. IPv6 loopback [::1] support when host supports IPv6 loopback binding.
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0") {
        let v6_port = v6_listener.local_addr().expect("v6 addr").port();
        let v6_server = thread::spawn(move || {
            if let Ok((mut s, _)) = v6_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}" );
            }
        });
        let resp_v6 = transport
            .send(&HttpRequest {
                method: "GET".to_string(),
                url: format!("http://[::1]:{v6_port}/v1/ping"),
                headers: vec![],
                body: None,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
            })
            .expect("ipv6 loopback ok");
        assert_eq!(resp_v6.status, 200);
        assert_eq!(resp_v6.body, b"{}");
        let _ = v6_server.join();
    }

    // 7. Scheme & non-loopback HTTP guards & HTTPS TLS transport requirement.
    for bad_url in [
        "file:///etc/passwd",
        "ftp://127.0.0.1/file",
        "ws://127.0.0.1/socket",
        "http://api.onesay.com/v1/test",
    ] {
        let err = transport
            .send(&HttpRequest {
                method: "GET".to_string(),
                url: bad_url.to_string(),
                headers: vec![],
                body: None,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
            })
            .expect_err("forbidden scheme/non-loopback HTTP must fail");
        assert_eq!(err.error_type, "sdk.invalid_input");
    }

    let tls_err = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: "https://api.onesay.com/v1/test".to_string(),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
        })
        .expect_err("https on loopback-only transport must require TLS transport");
    assert_eq!(tls_err.error_type, "sdk.tls_transport_required");
}

#[test]
fn std_http_transport_enforces_socket_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            thread::sleep(Duration::from_millis(450));
            drop(stream);
        }
    });

    let err = StdHttpTransport::new()
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{}/slow", addr.port()),
            headers: vec![],
            body: None,
            timeout: Duration::from_millis(120),
            max_response_bytes: 1024,
        })
        .expect_err("stalled server must time out");
    assert_eq!(err.error_type, "sdk.network");
    assert!(err.retryable);
    let _ = server.join();
}

#[test]
fn overflow_safe_timestamps_signed_date_rejection_chunked_trailer_limits_and_empty_post_length() {
    // 1. Saturating Retry-After HTTP-date delta & panic-free UnixTimestamp::duration_since.
    assert_eq!(
        parse_retry_after_ms("Wed, 21 Oct 2015 07:28:00 GMT", i64::MIN),
        Some(86_400_000)
    );
    assert_eq!(
        parse_retry_after_ms("Wed, 21 Oct 2015 07:28:00 GMT", i64::MAX),
        Some(0)
    );
    assert_eq!(
        UnixTimestamp::new(i64::MAX, 0).duration_since(UnixTimestamp::new(i64::MIN, 0)),
        Some(Duration::new(u64::MAX, 0))
    );
    assert_eq!(
        UnixTimestamp::new(100, 1_000_000_000).duration_since(UnixTimestamp::new(50, 0)),
        None
    );
    assert_eq!(
        UnixTimestamp::new(100, 0).duration_since(UnixTimestamp::new(50, 2_000_000_000)),
        None
    );
    assert_eq!(
        UnixTimestamp::new(100, 100).duration_since(UnixTimestamp::new(99, 500_000_000)),
        Some(Duration::new(0, 500_000_100))
    );

    // 2. HTTP-date parser rejects signed numeric fields and non-2-digit time components.
    for bad_http_date in [
        "Wed, +21 Oct 2015 07:28:00 GMT",
        "Wed, -1 Oct 2015 07:28:00 GMT",
        "Wed, 21 Oct +2015 07:28:00 GMT",
        "Wed, 21 Oct -2015 07:28:00 GMT",
        "Wed, 21 Oct 2015 +7:28:00 GMT",
        "Wed, 21 Oct 2015 07:+8:00 GMT",
        "Wed, 21 Oct 2015 07:28:-1 GMT",
        "Wed, 21 Oct 2015 7:28:00 GMT",
    ] {
        assert_eq!(
            parse_http_date_unix_secs(bad_http_date),
            None,
            "expected HTTP-date rejection for '{bad_http_date}'"
        );
    }

    let transport = StdHttpTransport::new();

    // 3. Status line rejects signed or out-of-range HTTP status codes.
    for bad_status in [
        &b"HTTP/1.1 +20 OK\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 099 Bad\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 600 Bad\r\nContent-Length: 0\r\n\r\n"[..],
    ] {
        let (url, h) = spawn_one_shot_http_server(bad_status.to_vec());
        let err = transport
            .send(&HttpRequest {
                method: "GET".to_string(),
                url: format!("{url}/bad-status"),
                headers: vec![],
                body: None,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
            })
            .expect_err("signed or out-of-range status must fail");
        assert_eq!(err.error_type, "sdk.response_invalid");
        let _ = h.join();
    }

    // 4. Chunked transfer enforces trailer header count and byte limits.
    let mut too_many_trailers =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n".to_vec();
    for idx in 0..260 {
        too_many_trailers.extend_from_slice(format!("X-T-{idx}: v\r\n").as_bytes());
    }
    too_many_trailers.extend_from_slice(b"\r\n");
    let (url_tr_cnt, h_tr_cnt) = spawn_one_shot_http_server(too_many_trailers);
    let err_cnt = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_tr_cnt}/trailers-count"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
        })
        .expect_err("excessive chunked trailer count must fail");
    assert_eq!(err_cnt.error_type, "sdk.response_invalid");
    let _ = h_tr_cnt.join();

    let mut huge_trailers =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n".to_vec();
    let big_val = "A".repeat(4096);
    for idx in 0..20 {
        huge_trailers.extend_from_slice(format!("X-Big-{idx}: {big_val}\r\n").as_bytes());
    }
    huge_trailers.extend_from_slice(b"\r\n");
    let (url_tr_bytes, h_tr_bytes) = spawn_one_shot_http_server(huge_trailers);
    let err_bytes = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_tr_bytes}/trailers-bytes"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
        })
        .expect_err("oversized chunked trailers must fail");
    assert_eq!(err_bytes.error_type, "sdk.response_invalid");
    let _ = h_tr_bytes.join();

    // 5. Bodyless POST and PUT emit Content-Length: 0 automatically; GET does not.
    for method in ["POST", "PUT"] {
        let (url_m, h_m) = spawn_one_shot_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        );
        let resp = transport
            .send(&HttpRequest {
                method: method.to_string(),
                url: format!("{url_m}/empty-{method}"),
                headers: vec![],
                body: None,
                timeout: Duration::from_secs(5),
                max_response_bytes: 1024,
            })
            .expect("empty POST/PUT ok");
        assert_eq!(resp.status, 200);
        let req_head = h_m.join().expect("join");
        assert!(
            req_head.contains("Content-Length: 0\r\n"),
            "expected automatic Content-Length: 0 on bodyless {method}, got: {req_head}"
        );
    }

    let (url_get, h_get) = spawn_one_shot_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
    );
    let _ = transport
        .send(&HttpRequest {
            method: "GET".to_string(),
            url: format!("{url_get}/empty-get"),
            headers: vec![],
            body: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 1024,
        })
        .expect("empty GET ok");
    let get_head = h_get.join().expect("join");
    assert!(!get_head.contains("Content-Length:"));
}
