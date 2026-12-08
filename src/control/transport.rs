//! Pluggable `HttpTransport` trait and pure-`std` bounded HTTP/1.1 loopback transport (`StdHttpTransport`).
//!
//! Security & boundedness invariants:
//! - Strictly enforces `http`/`https` schemes and rejects embedded credentials, fragments, or control characters.
//! - Refuses all HTTP `3xx` redirects (`sdk.redirect_refused`) without following `Location`.
//! - Enforces streaming byte caps (`1 MiB` Control default / `64 KiB` RTC & Guest) on both
//!   `Content-Length` and `Transfer-Encoding: chunked` responses before buffering unbounded memory.
//! - Applies socket connect, write, and rolling deadline read timeouts.
//! - `StdHttpTransport` operates purely on `std::net::TcpStream` for zero-dependency loopback HTTP;
//!   production HTTPS applications inject a TLS-capable `HttpTransport` (e.g., `reqwest`, `hyper`, or `ureq`).

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv6Addr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::control::errors::{has_ascii_control, OneSayError};
use crate::control::generated::generated_spec::REQUEST_ID_HEADER;

/// Default maximum response body size for standard Control API calls (1 MiB).
pub const CONTROL_MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Strict maximum response body size for RTC admission and anonymous Guest endpoints (64 KiB).
pub const RTC_AND_GUEST_MAX_RESPONSE_BYTES: usize = 65_536;

/// Default per-request HTTP timeout for Control API calls.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on per-request Control API HTTP timeouts.
pub const MAX_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

const MAX_RESPONSE_HEADER_BYTES: usize = 65_536;
const MAX_RESPONSE_HEADER_COUNT: usize = 256;

/// Outbound HTTP request passed to `HttpTransport::send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl HttpRequest {
    /// Looks up the first header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Inbound bounded HTTP response returned by `HttpTransport::send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Looks up the first header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Concurrency-safe pluggable HTTP transport abstraction for OneSay Control clients.
///
/// Implementations MUST enforce `request.max_response_bytes`, apply `request.timeout`,
/// and refuse `3xx` redirects without following `Location`.
pub trait HttpTransport: Send + Sync {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, OneSayError>;
}

/// Zero-external-dependency HTTP/1.1 transport built directly on `std::net::TcpStream`.
///
/// Serves loopback HTTP (`http://127.0.0.1`, `http://localhost`, `http://[::1]`) with
/// streaming byte limits, `Content-Length` + `Transfer-Encoding: chunked` support,
/// `3xx` redirect refusal, and connect/read/write timeouts.
///
/// For production `https://` endpoints, supply a TLS-backed `HttpTransport` implementation
/// (for example wrapping `reqwest`, `hyper`, or `ureq`) via `OneSayClientConfig::with_transport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdHttpTransport;

impl StdHttpTransport {
    pub const fn new() -> Self {
        Self
    }
}

impl HttpTransport for StdHttpTransport {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, OneSayError> {
        if request.max_response_bytes == 0 {
            return Err(OneSayError::invalid_input(
                "max_response_bytes must be >= 1",
            ));
        }
        if request.timeout.is_zero() || request.timeout > MAX_HTTP_TIMEOUT {
            return Err(OneSayError::invalid_input(format!(
                "HTTP request timeout must be > 0 and <= {}s",
                MAX_HTTP_TIMEOUT.as_secs()
            )));
        }
        if request.method.is_empty()
            || !request
                .method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(OneSayError::invalid_input("invalid HTTP method"));
        }

        let parsed = parse_transport_url(&request.url)?;
        if parsed.scheme == "https" {
            return Err(OneSayError::tls_transport_required(&request.url));
        }
        if !parsed.is_loopback {
            return Err(OneSayError::invalid_input(
                "plain HTTP transport is permitted only for loopback hosts (localhost, 127.0.0.1, [::1])",
            ));
        }

        validate_outbound_headers(&request.headers)?;

        let deadline = Instant::now() + request.timeout;
        let stream = connect_loopback(&parsed.connect_host, parsed.port, deadline)?;

        let write_timeout = remaining_timeout(deadline)?;
        stream
            .set_write_timeout(Some(write_timeout))
            .map_err(|e| OneSayError::network(format!("failed setting write timeout: {e}"), true))?;

        let mut raw_req = Vec::with_capacity(
            256 + request.body.as_ref().map_or(0, Vec::len),
        );
        write!(
            raw_req,
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            request.method, parsed.request_target, parsed.host_header
        )
        .map_err(|e| OneSayError::invalid_input(format!("failed formatting HTTP request: {e}")))?;

        let has_content_length = request
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
        for (name, value) in &request.headers {
            if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
                continue;
            }
            write!(raw_req, "{name}: {value}\r\n").map_err(|e| {
                OneSayError::invalid_input(format!("failed formatting HTTP header: {e}"))
            })?;
        }
        if let Some(body) = &request.body {
            if !has_content_length {
                write!(raw_req, "Content-Length: {}\r\n", body.len()).map_err(|e| {
                    OneSayError::invalid_input(format!("failed formatting Content-Length: {e}"))
                })?;
            }
        } else if !has_content_length
            && (request.method.eq_ignore_ascii_case("POST")
                || request.method.eq_ignore_ascii_case("PUT"))
        {
            write!(raw_req, "Content-Length: 0\r\n").map_err(|e| {
                OneSayError::invalid_input(format!("failed formatting Content-Length: {e}"))
            })?;
        }
        raw_req.extend_from_slice(b"\r\n");
        if let Some(body) = &request.body {
            raw_req.extend_from_slice(body);
        }

        let mut writer = stream
            .try_clone()
            .map_err(|e| OneSayError::network(format!("failed cloning socket: {e}"), true))?;
        writer
            .write_all(&raw_req)
            .and_then(|_| writer.flush())
            .map_err(|e| OneSayError::network(format!("HTTP write failed: {e}"), true))?;
        drop(writer);

        let mut reader = BufReader::new(stream);
        let (status, headers) = read_status_and_headers(&mut reader, deadline)?;
        let request_id = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(REQUEST_ID_HEADER))
            .map(|(_, v)| v.as_str());

        if (300..400).contains(&status) {
            return Err(OneSayError::redirect_refused(status, request_id));
        }

        let no_body = request.method == "HEAD"
            || status == 204
            || status == 304
            || (100..200).contains(&status);
        if no_body {
            return Ok(HttpResponse {
                status,
                headers,
                body: Vec::new(),
            });
        }

        let is_chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        });

        let body = if is_chunked {
            read_chunked_body(
                &mut reader,
                request.max_response_bytes,
                status,
                request_id,
                deadline,
            )?
        } else if let Some(cl_val) = find_content_length(&headers, status, request_id)? {
            if cl_val > request.max_response_bytes {
                return Err(OneSayError::response_too_large(
                    request.max_response_bytes,
                    Some(status),
                    request_id,
                ));
            }
            read_exact_bounded(&mut reader, cl_val, status, request_id, deadline)?
        } else {
            read_until_eof_bounded(
                &mut reader,
                request.max_response_bytes,
                status,
                request_id,
                deadline,
            )?
        };

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

#[derive(Debug)]
struct ParsedTransportUrl {
    scheme: String,
    connect_host: String,
    host_header: String,
    port: u16,
    request_target: String,
    is_loopback: bool,
}

fn parse_transport_url(raw: &str) -> Result<ParsedTransportUrl, OneSayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(OneSayError::invalid_input("HTTP request URL is invalid"));
    }
    if trimmed.contains('#') {
        return Err(OneSayError::invalid_input(
            "HTTP request URL must not contain fragments",
        ));
    }
    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| OneSayError::invalid_input("HTTP request URL must include a scheme"))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(OneSayError::invalid_input(format!(
            "unsupported URL scheme '{scheme_raw}'; only http and https are permitted"
        )));
    }

    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let tail = &rest[split_idx..];
    if authority.is_empty() {
        return Err(OneSayError::invalid_input(
            "HTTP request URL must include a host",
        ));
    }
    if authority.contains('@') {
        return Err(OneSayError::invalid_input(
            "HTTP request URL must not contain embedded credentials",
        ));
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (connect_host, host_header, port, is_loopback) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| OneSayError::invalid_input("malformed IPv6 host in URL"))?;
        let inner = &authority[1..close];
        let addr = inner
            .parse::<Ipv6Addr>()
            .map_err(|_| OneSayError::invalid_input("invalid IPv6 address in URL"))?;
        let trailing = &authority[close + 1..];
        let port = if trailing.is_empty() {
            default_port
        } else if let Some(p_str) = trailing.strip_prefix(':') {
            parse_port(p_str)?
        } else {
            return Err(OneSayError::invalid_input("invalid authority suffix in URL"));
        };
        let canon = addr.to_string();
        let header = if port == default_port {
            format!("[{canon}]")
        } else {
            format!("[{canon}]:{port}")
        };
        (canon, header, port, addr == Ipv6Addr::LOCALHOST)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(OneSayError::invalid_input("invalid brackets in URL host"));
        }
        let (host_part, port) = match authority.split_once(':') {
            Some((h, p)) => (h, parse_port(p)?),
            None => (authority, default_port),
        };
        if host_part.is_empty()
            || host_part.contains("..")
            || host_part.starts_with('.')
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(OneSayError::invalid_input("invalid hostname in URL"));
        }
        let lower = host_part.to_ascii_lowercase();
        let trimmed_dot = lower.trim_end_matches('.');
        let is_lb = trimmed_dot == "localhost" || trimmed_dot == "127.0.0.1";
        let header = if port == default_port {
            lower.clone()
        } else {
            format!("{lower}:{port}")
        };
        (lower, header, port, is_lb)
    };

    let request_target = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };

    Ok(ParsedTransportUrl {
        scheme,
        connect_host,
        host_header,
        port,
        request_target,
        is_loopback,
    })
}

fn parse_port(raw: &str) -> Result<u16, OneSayError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OneSayError::invalid_input("invalid port in URL"));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| OneSayError::invalid_input("port out of range in URL"))?;
    if port == 0 {
        return Err(OneSayError::invalid_input("port must be non-zero"));
    }
    Ok(port)
}

fn validate_outbound_headers(headers: &[(String, String)]) -> Result<(), OneSayError> {
    for (name, value) in headers {
        if name.is_empty()
            || !name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                    )
            })
        {
            return Err(OneSayError::invalid_input(format!(
                "invalid HTTP header name '{name}'"
            )));
        }
        if has_ascii_control(value) {
            return Err(OneSayError::invalid_input(format!(
                "HTTP header '{name}' contains control characters"
            )));
        }
    }
    Ok(())
}

fn connect_loopback(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, OneSayError> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| OneSayError::network(format!("failed resolving loopback host '{host}': {e}"), true))?
        .collect();
    if addrs.is_empty() {
        return Err(OneSayError::network(
            format!("no socket addresses resolved for '{host}'"),
            true,
        ));
    }
    let mut last_err = None;
    for addr in addrs {
        let rem = remaining_timeout(deadline)?;
        match TcpStream::connect_timeout(&addr, rem) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(OneSayError::network(
        format!(
            "OneSay Control API HTTP connect failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "connection refused".to_string())
        ),
        true,
    ))
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, OneSayError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(OneSayError::network(
            "OneSay Control API HTTP request timed out",
            true,
        ));
    }
    Ok(deadline.duration_since(now))
}

fn refresh_read_timeout(reader: &mut BufReader<TcpStream>, deadline: Instant) -> Result<(), OneSayError> {
    let rem = remaining_timeout(deadline)?;
    reader
        .get_ref()
        .set_read_timeout(Some(rem))
        .map_err(|e| OneSayError::network(format!("failed setting read timeout: {e}"), true))
}

trait BoundedBufRead: BufRead {
    fn refresh_deadline(&mut self, deadline: Instant) -> Result<(), OneSayError>;
}

impl BoundedBufRead for BufReader<TcpStream> {
    fn refresh_deadline(&mut self, deadline: Instant) -> Result<(), OneSayError> {
        refresh_read_timeout(self, deadline)
    }
}

fn read_bounded_line<R: BoundedBufRead>(
    reader: &mut R,
    max_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, OneSayError> {
    let mut line = Vec::new();
    loop {
        reader.refresh_deadline(deadline)?;
        let (take, done) = match reader.fill_buf() {
            Ok(available) => {
                if available.is_empty() {
                    return Err(OneSayError::network(
                        "unexpected EOF while reading HTTP response line",
                        true,
                    ));
                }
                if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                    let take = nl_pos + 1;
                    if line.len() + take > max_len {
                        return Err(OneSayError::response_invalid(
                            "HTTP response header line exceeded maximum length",
                            None,
                            None,
                        ));
                    }
                    line.extend_from_slice(&available[..take]);
                    (take, true)
                } else {
                    let take = available.len();
                    if line.len() + take > max_len {
                        return Err(OneSayError::response_invalid(
                            "HTTP response header line exceeded maximum length",
                            None,
                            None,
                        ));
                    }
                    line.extend_from_slice(available);
                    (take, false)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    OneSayError::network("OneSay Control API HTTP request timed out", true)
                } else {
                    OneSayError::network(format!("HTTP read failed: {e}"), true)
                });
            }
        };
        reader.consume(take);
        if done {
            return Ok(line);
        }
    }
}

fn read_status_and_headers(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
) -> Result<(u16, Vec<(String, String)>), OneSayError> {
    let status_bytes = read_bounded_line(reader, 8192, deadline)?;
    let status_line = std::str::from_utf8(&status_bytes)
        .map_err(|_| OneSayError::response_invalid("HTTP status line is not valid UTF-8", None, None))?
        .trim_end_matches(['\r', '\n']);

    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !(version == "HTTP/1.1" || version == "HTTP/1.0")
        || code_str.len() != 3
        || !code_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(OneSayError::response_invalid(
            "malformed HTTP response status line",
            None,
            None,
        ));
    }
    let status = code_str.parse::<u16>().map_err(|_| {
        OneSayError::response_invalid("invalid HTTP status code", None, None)
    })?;
    if !(100..=599).contains(&status) {
        return Err(OneSayError::response_invalid(
            "HTTP status code out of valid 100..=599 range",
            None,
            None,
        ));
    }

    let mut headers = Vec::new();
    let mut total_header_bytes = status_bytes.len();
    loop {
        let line_bytes = read_bounded_line(reader, MAX_RESPONSE_HEADER_BYTES, deadline)?;
        total_header_bytes += line_bytes.len();
        if total_header_bytes > MAX_RESPONSE_HEADER_BYTES {
            return Err(OneSayError::response_invalid(
                "HTTP response headers exceeded maximum byte size",
                Some(status),
                None,
            ));
        }
        let line = std::str::from_utf8(&line_bytes).map_err(|_| {
            OneSayError::response_invalid("HTTP header line is not valid UTF-8", Some(status), None)
        })?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_RESPONSE_HEADER_COUNT {
            return Err(OneSayError::response_invalid(
                "HTTP response contained too many headers",
                Some(status),
                None,
            ));
        }
        let (name, value) = trimmed.split_once(':').ok_or_else(|| {
            OneSayError::response_invalid("malformed HTTP response header", Some(status), None)
        })?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }

    Ok((status, headers))
}

fn find_content_length(
    headers: &[(String, String)],
    status: u16,
    request_id: Option<&str>,
) -> Result<Option<usize>, OneSayError> {
    let mut parsed: Option<usize> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OneSayError::response_invalid(
                    "malformed Content-Length response header",
                    Some(status),
                    request_id,
                ));
            }
            let val = trimmed.parse::<usize>().map_err(|_| {
                OneSayError::response_invalid(
                    "Content-Length header overflow",
                    Some(status),
                    request_id,
                )
            })?;
            if let Some(prev) = parsed {
                if prev != val {
                    return Err(OneSayError::response_invalid(
                        "conflicting Content-Length response headers",
                        Some(status),
                        request_id,
                    ));
                }
            }
            parsed = Some(val);
        }
    }
    Ok(parsed)
}

fn read_exact_bounded<R: BoundedBufRead>(
    reader: &mut R,
    expected_len: usize,
    status: u16,
    request_id: Option<&str>,
    deadline: Instant,
) -> Result<Vec<u8>, OneSayError> {
    let mut out = Vec::with_capacity(expected_len.min(65_536));
    let mut remaining = expected_len;
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        reader.refresh_deadline(deadline)?;
        let want = remaining.min(scratch.len());
        let n = match reader.read(&mut scratch[..want]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    OneSayError::network("OneSay Control API HTTP request timed out", true)
                } else {
                    OneSayError::network(format!("HTTP body read failed: {e}"), true)
                });
            }
        };
        if n == 0 {
            return Err(OneSayError::response_invalid(
                "truncated HTTP response body",
                Some(status),
                request_id,
            ));
        }
        out.extend_from_slice(&scratch[..n]);
        remaining -= n;
    }
    Ok(out)
}

fn read_until_eof_bounded<R: BoundedBufRead>(
    reader: &mut R,
    max_bytes: usize,
    status: u16,
    request_id: Option<&str>,
    deadline: Instant,
) -> Result<Vec<u8>, OneSayError> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        reader.refresh_deadline(deadline)?;
        let n = match reader.read(&mut scratch) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    OneSayError::network("OneSay Control API HTTP request timed out", true)
                } else {
                    OneSayError::network(format!("HTTP body read failed: {e}"), true)
                });
            }
        };
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(OneSayError::response_too_large(
                max_bytes,
                Some(status),
                request_id,
            ));
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

fn read_chunked_body<R: BoundedBufRead>(
    reader: &mut R,
    max_bytes: usize,
    status: u16,
    request_id: Option<&str>,
    deadline: Instant,
) -> Result<Vec<u8>, OneSayError> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, 4096, deadline)?;
        let size_text = std::str::from_utf8(&size_line)
            .map_err(|_| {
                OneSayError::response_invalid(
                    "invalid UTF-8 in chunked transfer size",
                    Some(status),
                    request_id,
                )
            })?
            .trim_end_matches(['\r', '\n']);
        let hex_part = size_text.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(OneSayError::response_invalid(
                "malformed chunked transfer size",
                Some(status),
                request_id,
            ));
        }
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| {
            OneSayError::response_too_large(max_bytes, Some(status), request_id)
        })?;
        if chunk_size == 0 {
            // Drain optional trailer lines until blank line, enforcing header count and byte limits.
            let mut trailer_count = 0usize;
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = read_bounded_line(reader, MAX_RESPONSE_HEADER_BYTES, deadline)?;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                if trailer_bytes > MAX_RESPONSE_HEADER_BYTES {
                    return Err(OneSayError::response_invalid(
                        "HTTP chunked trailers exceeded maximum byte size",
                        Some(status),
                        request_id,
                    ));
                }
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
                trailer_count += 1;
                if trailer_count > MAX_RESPONSE_HEADER_COUNT {
                    return Err(OneSayError::response_invalid(
                        "HTTP chunked response contained too many trailer headers",
                        Some(status),
                        request_id,
                    ));
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(OneSayError::response_too_large(
                max_bytes,
                Some(status),
                request_id,
            ));
        }
        let chunk = read_exact_bounded(reader, chunk_size, status, request_id, deadline)?;
        out.extend_from_slice(&chunk);
        // Consume mandatory CRLF after chunk payload.
        let crlf = read_bounded_line(reader, 8, deadline)?;
        if crlf != b"\r\n" && crlf != b"\n" {
            return Err(OneSayError::response_invalid(
                "missing CRLF delimiter after HTTP chunk",
                Some(status),
                request_id,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Read};

    struct InterruptedReader<'a> {
        data: &'a [u8],
        pos: usize,
        toggle: bool,
    }

    impl<'a> InterruptedReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                toggle: true,
            }
        }
    }

    impl Read for InterruptedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.toggle = !self.toggle;
            if !self.toggle {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
            }
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            let n = 1.min(buf.len()).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl BufRead for InterruptedReader<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            self.toggle = !self.toggle;
            if !self.toggle {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
            }
            if self.pos >= self.data.len() {
                return Ok(&[]);
            }
            Ok(&self.data[self.pos..self.pos + 1])
        }

        fn consume(&mut self, amt: usize) {
            self.pos = (self.pos + amt).min(self.data.len());
        }
    }

    impl BoundedBufRead for InterruptedReader<'_> {
        fn refresh_deadline(&mut self, deadline: Instant) -> Result<(), OneSayError> {
            let _ = remaining_timeout(deadline)?;
            Ok(())
        }
    }

    #[test]
    fn http_readers_retry_on_interrupted_io() {
        let deadline = Instant::now() + Duration::from_secs(5);

        let mut line_reader = InterruptedReader::new(b"HTTP/1.1 200 OK\r\n");
        let line = read_bounded_line(&mut line_reader, 128, deadline).expect("line retry ok");
        assert_eq!(line, b"HTTP/1.1 200 OK\r\n");

        let mut exact_reader = InterruptedReader::new(b"hello");
        let exact = read_exact_bounded(&mut exact_reader, 5, 200, None, deadline).expect("exact retry ok");
        assert_eq!(exact, b"hello");

        let mut eof_reader = InterruptedReader::new(b"world!");
        let eof = read_until_eof_bounded(&mut eof_reader, 64, 200, None, deadline).expect("eof retry ok");
        assert_eq!(eof, b"world!");

        let mut chunk_reader = InterruptedReader::new(b"5\r\nhello\r\n0\r\nX-End: 1\r\n\r\n");
        let chunked = read_chunked_body(&mut chunk_reader, 64, 200, None, deadline).expect("chunked retry ok");
        assert_eq!(chunked, b"hello");
    }
}
