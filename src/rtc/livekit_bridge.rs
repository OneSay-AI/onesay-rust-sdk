//! Transparent LiveKit Room composition helpers (`connect_with_token_source`).
//!
//! Pre-join `OneSayTokenSource` composition guarantees:
//! - Never hides or wraps upstream `livekit::Room` in any OneSay struct.
//! - Never races `livekit::Room::connect` against an outer timeout.
//! - Preserves upstream LiveKit connect errors verbatim (`ConnectError::Room(E)`).
//! - Immediately zeroizes in-memory `participant_token` bytes after handoff.

use std::fmt;
use std::future::Future;

use crate::control::errors::OneSayError;
use crate::rtc::token_source::{
    LiveKitJoinCredentials, OneSayTokenSource, TokenResponseMetadata,
};

/// Distinguishes pre-join OneSay Control admission failures from unmodified upstream
/// LiveKit connection failures without collapsing or obscuring upstream errors.
#[derive(Debug, PartialEq)]
pub enum ConnectError<E> {
    Control(OneSayError),
    Room(E),
}

impl<E: fmt::Display> fmt::Display for ConnectError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Control(err) => write!(f, "OneSay pre-join control error: {err}"),
            Self::Room(err) => write!(f, "LiveKit room connect error: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display + std::error::Error + 'static> std::error::Error
    for ConnectError<E>
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Control(err) => Some(err),
            Self::Room(err) => Some(err),
        }
    }
}

/// Fetches pre-join OneSay admission material from `token_source`, passes `(&server_url, &participant_token)`
/// directly to `connect` (calling unmodified upstream `livekit::Room::connect`), zeroizes
/// `participant_token` immediately in memory, and returns the caller's unmodified room handle verbatim.
pub fn connect_with_token_source<R, E, F>(
    token_source: &OneSayTokenSource,
    participant_name_override: Option<&str>,
    connect: F,
) -> Result<(R, TokenResponseMetadata), ConnectError<E>>
where
    F: FnOnce(&str, &str) -> Result<R, E>,
{
    let credentials = token_source
        .fetch(participant_name_override)
        .map_err(ConnectError::Control)?;
    let room_result = connect(credentials.server_url(), credentials.participant_token());
    let metadata = credentials.into_metadata();
    let room = room_result.map_err(ConnectError::Room)?;
    Ok((room, metadata))
}

/// Async variant of `connect_with_token_source` for `async fn` callers integrating directly
/// with unmodified `livekit::Room::connect(creds.server_url(), creds.participant_token(), RoomOptions::default()).await`.
///
/// Note: pre-join `token_source.fetch(...)` performs a synchronous blocking Control API call
/// before invoking `connect`. In high-concurrency Tokio runtimes, offload `token_source.fetch(...)`
/// via `tokio::task::spawn_blocking` and then pass the returned `LiveKitJoinCredentials` directly
/// to `livekit::Room::connect(...).await`.
///
/// `LiveKitJoinCredentials` automatically zeroizes `participant_token` when dropped as soon as
/// `connect` completes. Zero outer timeout wraps the returned future.
pub async fn connect_with_token_source_async<R, E, F, Fut>(
    token_source: &OneSayTokenSource,
    participant_name_override: Option<&str>,
    connect: F,
) -> Result<(R, TokenResponseMetadata), ConnectError<E>>
where
    F: FnOnce(LiveKitJoinCredentials) -> Fut,
    Fut: Future<Output = Result<R, E>>,
{
    let credentials = token_source
        .fetch(participant_name_override)
        .map_err(ConnectError::Control)?;
    let metadata = TokenResponseMetadata {
        server_url: credentials.server_url().to_string(),
        participant_name: credentials.participant_name().to_string(),
        room_name: credentials.room_name().to_string(),
    };
    let room = connect(credentials).await.map_err(ConnectError::Room)?;
    Ok((room, metadata))
}

/// Canonical upstream `livekit::e2ee::key_provider::KeyProviderOptions` alignment profile
/// for opt-in OneSay E2EE rooms (used alongside `OneSayE2eeKeyPoller`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveKitE2eeKeyProviderProfile {
    pub keyring_size: usize,
    pub ratchet_window_size: usize,
    pub failure_tolerance: i32,
    pub shared_key: bool,
}

impl Default for LiveKitE2eeKeyProviderProfile {
    fn default() -> Self {
        Self::onesay_default()
    }
}

impl LiveKitE2eeKeyProviderProfile {
    /// Returns the canonical OneSay E2EE profile matching upstream LiveKit `KeyProviderOptions`:
    /// per-participant keys (`shared_key = false`), 16-slot keyring, `ratchet_window_size = 0`,
    /// and `failure_tolerance = -1`.
    pub const fn onesay_default() -> Self {
        Self {
            keyring_size: 16,
            ratchet_window_size: 0,
            failure_tolerance: -1,
            shared_key: false,
        }
    }
}
