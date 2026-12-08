//! LiveKit-native RTC composition: `OneSayTokenSource`,
//! monotonic `OneSayConsentStateMachine` & `OneSayConsentObserver`, opt-in `OneSayE2eeKeyPoller`,
//! post-disconnect `fetch_call_end_reason`, and transparent `connect_with_token_source`.

pub mod consent;
pub mod diagnosis;
pub mod e2ee;
pub mod livekit_bridge;
pub mod token_source;

pub use consent::{
    parse_consent_from_attributes, parse_consent_from_jwt_claims, parse_consent_snapshot,
    AttributeMap, ConsentReducer, ConsentSnapshot, OneSayConsentObserver,
    OneSayConsentStateMachine, CONSENT_ATTR_CONTENT_DELIVERY, CONSENT_ATTR_EPOCH,
};
pub use diagnosis::{fetch_call_end_reason, CallEndDiagnosis, CallEndDiagnosisRequest};
pub use e2ee::{
    E2eeKeyPollErrorEvent, E2eeKeyPollerConfig, E2eePollerStats, MediaKeySink, MediaKeysFetcher,
    OneSayE2eeKeyPoller, PollErrorCallback, UtcClockFn, DEFAULT_E2EE_POLL_INTERVAL,
    E2EE_KEYRING_SIZE, E2EE_MEDIA_KEY_BYTE_LENGTH,
};
pub use livekit_bridge::{
    connect_with_token_source, connect_with_token_source_async, ConnectError,
    LiveKitE2eeKeyProviderProfile,
};
pub use token_source::{
    AdmissionSnapshot, AuthenticatedConfig, DeviceConfig, GuestConfig, LiveKitJoinCredentials,
    OneSayTokenSource, SleepFn, TokenResponseMetadata, TokenSourceOptions,
    DEFAULT_DEVICE_AGENT_PROFILE, MAX_ROOM_PREPARATION_ATTEMPTS,
    MAX_ROOM_PREPARATION_RETRY_DELAY_MS,
};
