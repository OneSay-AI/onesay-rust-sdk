//! Opt-in 15-second E2EE media-key poller with RFC 5869 HKDF-SHA256 derivation,
//! future-epoch pre-loading before active-epoch installation/activation, buffer zeroization,
//! and transient HTTP/429 key retention.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::control::client::ControlApi;
use crate::control::errors::OneSayError;
use crate::control::generated::generated_models::{RTCMediaKeyEntry, RTCMediaKeysResource};
use crate::crypto::{
    base64_decode_std, hkdf_sha256, parse_rfc3339_utc, zeroize_vec, UnixTimestamp,
};

/// Canonical 15-second media-key polling cadence.
pub const DEFAULT_E2EE_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Canonical 32-byte raw E2EE media key size.
pub const E2EE_MEDIA_KEY_BYTE_LENGTH: usize = 32;

/// Canonical 16-slot LiveKit keyring size (`key_index = epoch % 16`).
pub const E2EE_KEYRING_SIZE: i64 = 16;

const MIN_E2EE_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_SCHEDULE_AHEAD: Duration = Duration::from_secs(3600);

/// Sink receiving validated 32-byte E2EE media keys (and optional HKDF-SHA256 derived subkeys)
/// plus sender key-index activation notifications for upstream LiveKit E2EE key providers.
///
/// `OneSayE2eeKeyPoller` passes an isolated slice copy and immediately zeroizes its temporary
/// buffer after `install_media_key` returns; implementations retaining key bytes must copy them.
pub trait MediaKeySink: Send + Sync {
    fn install_media_key(
        &self,
        key_data: &[u8],
        participant_identity: &str,
        key_index: u32,
    ) -> Result<(), OneSayError>;

    fn activate_sender_key_index(
        &self,
        key_index: u32,
        participant_identity: &str,
    ) -> Result<(), OneSayError>;
}

/// Non-fatal polling error event emitted while existing installed keys remain active so
/// transient HTTP/429 failures NEVER drop the live RTC call.
#[derive(Debug, Clone, PartialEq)]
pub struct E2eeKeyPollErrorEvent {
    pub error: OneSayError,
    pub retained_existing_keys: bool,
}

/// Concurrency-safe runtime counters from `OneSayE2eeKeyPoller`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E2eePollerStats {
    pub installed_key_count: usize,
    pub successful_polls: usize,
    pub consecutive_failures: usize,
    pub active_sender_epoch: Option<i64>,
    pub active_sender_key_index: Option<u32>,
}

/// Fetch callback type for retrieving `/v1/rtc/connections/{connection_id}/media-keys`.
pub type MediaKeysFetcher = Arc<dyn Fn() -> Result<RTCMediaKeysResource, OneSayError> + Send + Sync>;

/// Error listener callback invoked on non-fatal polling failures.
pub type PollErrorCallback = Arc<dyn Fn(E2eeKeyPollErrorEvent) + Send + Sync>;

/// Clock callback returning current UTC timestamp for `starts_at` activation scheduling.
pub type UtcClockFn = Arc<dyn Fn() -> UnixTimestamp + Send + Sync>;

/// Configuration for opt-in `OneSayE2eeKeyPoller`.
#[derive(Clone)]
pub struct E2eeKeyPollerConfig {
    pub connection_id: String,
    pub connection_generation: i64,
    pub control: Option<Arc<dyn ControlApi>>,
    pub fetch_keys: Option<MediaKeysFetcher>,
    pub sink: Arc<dyn MediaKeySink>,
    pub poll_interval: Duration,
    pub on_error: Option<PollErrorCallback>,
    /// When `true`, derives a 32-byte subkey using RFC 5869 HKDF-SHA256 prior to calling `sink`.
    /// When `false` (default), passes validated 32-byte raw keys directly for LiveKit's key provider.
    pub derive_hkdf: bool,
    pub hkdf_salt: Vec<u8>,
    pub hkdf_info_prefix: String,
    pub now_fn: Option<UtcClockFn>,
}

impl E2eeKeyPollerConfig {
    pub fn with_control(
        connection_id: impl Into<String>,
        connection_generation: i64,
        control: Arc<dyn ControlApi>,
        sink: Arc<dyn MediaKeySink>,
    ) -> Self {
        Self {
            connection_id: connection_id.into(),
            connection_generation,
            control: Some(control),
            fetch_keys: None,
            sink,
            poll_interval: DEFAULT_E2EE_POLL_INTERVAL,
            on_error: None,
            derive_hkdf: false,
            hkdf_salt: Vec::new(),
            hkdf_info_prefix: String::new(),
            now_fn: None,
        }
    }

    pub fn with_fetcher(
        connection_id: impl Into<String>,
        connection_generation: i64,
        fetch_keys: MediaKeysFetcher,
        sink: Arc<dyn MediaKeySink>,
    ) -> Self {
        Self {
            connection_id: connection_id.into(),
            connection_generation,
            control: None,
            fetch_keys: Some(fetch_keys),
            sink,
            poll_interval: DEFAULT_E2EE_POLL_INTERVAL,
            on_error: None,
            derive_hkdf: false,
            hkdf_salt: Vec::new(),
            hkdf_info_prefix: String::new(),
            now_fn: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InstalledKeyId {
    identity: String,
    epoch: i64,
}

struct ValidatedKeyEntry {
    identity: String,
    epoch: i64,
    key_index: u32,
    starts_at: UnixTimestamp,
    raw_key: Vec<u8>,
}

impl ValidatedKeyEntry {
    fn activation(&self) -> ScheduledSenderActivation {
        ScheduledSenderActivation {
            identity: self.identity.clone(),
            epoch: self.epoch,
            key_index: self.key_index,
        }
    }
}

impl Drop for ValidatedKeyEntry {
    fn drop(&mut self) {
        zeroize_vec(&mut self.raw_key);
    }
}

/// Key-free metadata handed to delayed sender-key activation threads so no raw or encoded
/// key material is ever retained across timer sleeps.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScheduledSenderActivation {
    identity: String,
    epoch: i64,
    key_index: u32,
}

struct PollerMutableState {
    stopped: bool,
    running: bool,
    installed_keys: BTreeSet<InstalledKeyId>,
    consecutive_failures: usize,
    successful_polls: usize,
    active_sender_epoch: Option<i64>,
    active_sender_key_index: Option<u32>,
    pending_activation_epoch: Option<i64>,
    poll_thread: Option<JoinHandle<()>>,
    activation_threads: Vec<(Arc<AtomicBool>, JoinHandle<()>)>,
}

struct PollerCore {
    connection_id: String,
    connection_generation: i64,
    fetch_keys: MediaKeysFetcher,
    sink: Arc<dyn MediaKeySink>,
    poll_interval: Duration,
    on_error: Option<PollErrorCallback>,
    derive_hkdf: bool,
    hkdf_salt: Vec<u8>,
    hkdf_info_prefix: String,
    now_fn: UtcClockFn,
    stop_flag: AtomicBool,
    wake_pair: (Mutex<bool>, Condvar),
    state: Mutex<PollerMutableState>,
}

/// Concurrency-safe (`Send + Sync`) opt-in E2EE media-key poller.
///
/// Key rotation guarantees:
/// - Stages future epochs in the 16-slot keyring BEFORE installing/activating the active epoch.
/// - Copies each key slice before calling `MediaKeySink` and immediately zeroizes temporary buffers.
/// - Retains currently installed keys on transient HTTP/429 failures without disconnecting the call.
pub struct OneSayE2eeKeyPoller {
    core: Arc<PollerCore>,
}

impl OneSayE2eeKeyPoller {
    pub fn new(config: E2eeKeyPollerConfig) -> Result<Self, OneSayError> {
        if config.connection_id.is_empty() {
            return Err(OneSayError::invalid_input(
                "connection_id must not be empty",
            ));
        }
        let fetcher: MediaKeysFetcher = match (config.fetch_keys, config.control) {
            (Some(f), _) => f,
            (None, Some(ctrl)) => {
                let conn_id = config.connection_id.clone();
                Arc::new(move || ctrl.get_rtc_media_keys(&conn_id, None).map(|r| r.data))
            }
            (None, None) => {
                return Err(OneSayError::invalid_input(
                    "either control or fetch_keys must be provided",
                ));
            }
        };

        let poll_interval = if config.poll_interval.is_zero() {
            DEFAULT_E2EE_POLL_INTERVAL
        } else if config.poll_interval < MIN_E2EE_POLL_INTERVAL {
            MIN_E2EE_POLL_INTERVAL
        } else {
            config.poll_interval
        };
        let now_fn = config
            .now_fn
            .unwrap_or_else(|| Arc::new(UnixTimestamp::now_utc));

        Ok(Self {
            core: Arc::new(PollerCore {
                connection_id: config.connection_id,
                connection_generation: config.connection_generation,
                fetch_keys: fetcher,
                sink: config.sink,
                poll_interval,
                on_error: config.on_error,
                derive_hkdf: config.derive_hkdf,
                hkdf_salt: config.hkdf_salt,
                hkdf_info_prefix: config.hkdf_info_prefix,
                now_fn,
                stop_flag: AtomicBool::new(false),
                wake_pair: (Mutex::new(false), Condvar::new()),
                state: Mutex::new(PollerMutableState {
                    stopped: false,
                    running: false,
                    installed_keys: BTreeSet::new(),
                    consecutive_failures: 0,
                    successful_polls: 0,
                    active_sender_epoch: None,
                    active_sender_key_index: None,
                    pending_activation_epoch: None,
                    poll_thread: None,
                    activation_threads: Vec::new(),
                }),
            }),
        })
    }

    /// Returns a concurrency-safe snapshot of poller metrics and active sender epoch state.
    pub fn stats(&self) -> E2eePollerStats {
        let guard = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        E2eePollerStats {
            installed_key_count: guard.installed_keys.len(),
            successful_polls: guard.successful_polls,
            consecutive_failures: guard.consecutive_failures,
            active_sender_epoch: guard.active_sender_epoch,
            active_sender_key_index: guard.active_sender_key_index,
        }
    }

    /// Returns the number of tracked activation thread handles currently held by the poller.
    pub fn pending_activation_thread_count(&self) -> usize {
        let guard = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.activation_threads.len()
    }

    /// Executes a single media-key fetch and installs any newly issued keys.
    /// On error, retains all existing keys, notifies `on_error`, and returns `false`.
    pub fn refresh_once(&self) -> bool {
        self.core.refresh_once()
    }

    /// Starts background polling at `poll_interval` (default 15 seconds).
    pub fn start(&self, immediate_refresh: bool) {
        let mut guard = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.stopped || guard.running {
            return;
        }
        guard.running = true;
        let core = Arc::clone(&self.core);
        let handle = thread::spawn(move || {
            if immediate_refresh {
                core.refresh_once();
            }
            loop {
                if !core.wait_interval(core.poll_interval, None) {
                    return;
                }
                if core.stop_flag.load(Ordering::SeqCst) {
                    return;
                }
                core.refresh_once();
            }
        });
        guard.poll_thread = Some(handle);
    }

    /// Stops background polling, cancels pending sender epoch activations, clears installed tracking,
    /// and joins all worker threads cleanly.
    pub fn stop(&self) {
        self.core.stop_flag.store(true, Ordering::SeqCst);
        let (poll_handle, act_handles) = {
            let mut guard = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.stopped = true;
            guard.running = false;
            guard.pending_activation_epoch = None;
            guard.active_sender_epoch = None;
            guard.active_sender_key_index = None;
            guard.installed_keys.clear();
            let poll_handle = guard.poll_thread.take();
            let act_handles = std::mem::take(&mut guard.activation_threads);
            (poll_handle, act_handles)
        };
        for (cancel_flag, _) in &act_handles {
            cancel_flag.store(true, Ordering::SeqCst);
        }
        let (lock, cvar) = &self.core.wake_pair;
        {
            let mut wake = lock.lock().unwrap_or_else(|e| e.into_inner());
            *wake = true;
            cvar.notify_all();
        }
        if let Some(handle) = poll_handle {
            let _ = handle.join();
        }
        for (_, handle) in act_handles {
            let _ = handle.join();
        }
    }
}

impl Drop for OneSayE2eeKeyPoller {
    fn drop(&mut self) {
        self.stop();
    }
}

impl PollerCore {
    fn refresh_once(self: &Arc<Self>) -> bool {
        if self.stop_flag.load(Ordering::SeqCst) {
            return false;
        }
        let resource = match (self.fetch_keys)() {
            Ok(r) => r,
            Err(err) => {
                self.record_failure(err);
                return false;
            }
        };
        if let Err(err) = self.apply_resource(&resource) {
            self.record_failure(err);
            return false;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.stopped {
            guard.consecutive_failures = 0;
            guard.successful_polls += 1;
        }
        true
    }

    fn record_failure(&self, error: OneSayError) {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.stopped {
                return;
            }
            guard.consecutive_failures += 1;
        }
        if let Some(cb) = &self.on_error {
            cb(E2eeKeyPollErrorEvent {
                error,
                retained_existing_keys: true,
            });
        }
    }

    fn apply_resource(self: &Arc<Self>, res: &RTCMediaKeysResource) -> Result<(), OneSayError> {
        if res.connection_id != self.connection_id
            || res.connection_generation != self.connection_generation
            || res.media_encryption != "e2ee"
        {
            return Err(OneSayError::response_invalid_with_type(
                "RTC media key response does not match the active E2EE connection",
                None,
                None,
                "sdk.rtc_encryption",
            ));
        }

        let current_time = (self.now_fn)();

        // Validate all receiver and sender entries up front before mutating keyring.
        let mut validated_receivers = Vec::new();
        for recv in &res.receivers {
            let entries = validate_media_key_entries(
                recv.keys.as_deref().unwrap_or(&[]),
                &recv.publisher_identity,
            )?;
            validated_receivers.extend(entries);
        }

        let mut validated_sender = Vec::new();
        if let Some(sender) = &res.sender {
            let mut entries = validate_media_key_entries(
                sender.keys.as_deref().unwrap_or(&[]),
                &sender.publisher_identity,
            )?;
            entries.sort_by_key(|e| e.epoch);
            validated_sender = entries;
        }

        // 1. Install receiver keys first (pre-loading future receiver epochs before active epochs).
        let (future_receivers, active_receivers): (Vec<_>, Vec<_>) = validated_receivers
            .into_iter()
            .partition(|entry| entry.starts_at > current_time);
        for entry in &future_receivers {
            self.install_if_needed(entry)?;
        }
        for entry in &active_receivers {
            self.install_if_needed(entry)?;
        }

        if validated_sender.is_empty() {
            return Ok(());
        }

        // 2. Stage future sender epochs BEFORE installing/activating the current active sender epoch.
        let mut future_sender = Vec::new();
        let mut eligible_sender = Vec::new();
        for entry in &validated_sender {
            if entry.starts_at > current_time {
                future_sender.push(entry);
            } else {
                eligible_sender.push(entry);
            }
        }
        for entry in &future_sender {
            self.install_if_needed(entry)?;
        }
        for entry in &eligible_sender {
            self.install_if_needed(entry)?;
        }

        let latest_eligible = eligible_sender.last().copied();
        let (chosen_active, should_activate) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.stopped {
                return Ok(());
            }
            let chosen = if let Some(entry) = latest_eligible {
                Some(entry)
            } else if guard.active_sender_epoch.is_none() {
                // Clock-skew fallback on initial bootstrap: activate earliest staged epoch so media can send.
                validated_sender.first()
            } else {
                None
            };
            let activate = match chosen {
                Some(c) => guard.active_sender_epoch.is_none_or(|cur| c.epoch > cur),
                None => false,
            };
            (chosen.map(ValidatedKeyEntry::activation), activate)
        };

        if should_activate {
            if let Some(chosen) = chosen_active {
                self.sink
                    .activate_sender_key_index(chosen.key_index, &chosen.identity)?;
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !guard.stopped
                    && guard
                        .active_sender_epoch
                        .is_none_or(|cur| chosen.epoch > cur)
                {
                    guard.active_sender_epoch = Some(chosen.epoch);
                    guard.active_sender_key_index = Some(chosen.key_index);
                }
            }
        }

        let active_epoch = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.active_sender_epoch
        };

        let next_future = validated_sender
            .iter()
            .find(|entry| {
                entry.starts_at > current_time
                    && active_epoch.is_none_or(|cur| entry.epoch > cur)
            })
            .map(|entry| (entry.activation(), entry.starts_at));

        if let Some((activation, starts_at)) = next_future {
            self.schedule_sender_activation(activation, starts_at, current_time);
        } else {
            self.cancel_pending_activations();
        }

        Ok(())
    }

    fn install_if_needed(&self, entry: &ValidatedKeyEntry) -> Result<(), OneSayError> {
        let key_id = InstalledKeyId {
            identity: entry.identity.clone(),
            epoch: entry.epoch,
        };
        {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.stopped || guard.installed_keys.contains(&key_id) {
                return Ok(());
            }
        }

        if entry.raw_key.len() != E2EE_MEDIA_KEY_BYTE_LENGTH {
            return Err(OneSayError::response_invalid_with_type(
                "RTC media key material must decode to 32 bytes",
                None,
                None,
                "sdk.rtc_encryption",
            ));
        }

        let mut derived_key = Vec::new();
        let mut sink_copy = if self.derive_hkdf {
            let info = format!("{}{}:{}", self.hkdf_info_prefix, entry.identity, entry.epoch);
            match hkdf_sha256(
                &entry.raw_key,
                &self.hkdf_salt,
                info.as_bytes(),
                E2EE_MEDIA_KEY_BYTE_LENGTH,
            ) {
                Ok(dk) => {
                    derived_key = dk;
                    derived_key.clone()
                }
                Err(msg) => {
                    return Err(OneSayError::invalid_input(msg));
                }
            }
        } else {
            entry.raw_key.clone()
        };

        let install_result =
            self.sink
                .install_media_key(&sink_copy, &entry.identity, entry.key_index);

        // Immediately zeroize all temporary key material slices.
        zeroize_vec(&mut sink_copy);
        zeroize_vec(&mut derived_key);

        install_result?;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.stopped {
            guard.installed_keys.insert(key_id);
        }
        Ok(())
    }

    fn notify_waiters(&self) {
        let (lock, cvar) = &self.wake_pair;
        let _wake = lock.lock().unwrap_or_else(|e| e.into_inner());
        cvar.notify_all();
    }

    fn schedule_sender_activation(
        self: &Arc<Self>,
        activation: ScheduledSenderActivation,
        starts_at: UnixTimestamp,
        current_time: UnixTimestamp,
    ) {
        let Some(rotation_delay) = starts_at.duration_since(current_time) else {
            return;
        };
        if rotation_delay > MAX_SCHEDULE_AHEAD {
            self.cancel_pending_activations();
            return;
        }

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (cancelled_handles, finished_handles) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.stopped {
                return;
            }
            // Reap finished activation handles before evaluating or spawning new work.
            let mut finished = Vec::new();
            let mut still_running = Vec::with_capacity(guard.activation_threads.len());
            for (flag, handle) in guard.activation_threads.drain(..) {
                if handle.is_finished() {
                    finished.push(handle);
                } else {
                    still_running.push((flag, handle));
                }
            }
            guard.activation_threads = still_running;

            if guard.pending_activation_epoch == Some(activation.epoch) {
                drop(guard);
                for handle in finished {
                    let _ = handle.join();
                }
                return;
            }

            let prior = std::mem::take(&mut guard.activation_threads);
            for (flag, _) in &prior {
                flag.store(true, Ordering::SeqCst);
            }
            guard.pending_activation_epoch = Some(activation.epoch);
            let core = Arc::clone(self);
            let local_cancel = Arc::clone(&cancel_flag);
            let handle = thread::spawn(move || {
                if !core.wait_interval(rotation_delay, Some(&local_cancel)) {
                    return;
                }
                core.activate_scheduled_sender_key(&activation);
            });
            guard.activation_threads.push((cancel_flag, handle));
            (prior, finished)
        };

        // Acquire wake_pair mutex before notify_all to eliminate lost-wakeup races.
        self.notify_waiters();

        for handle in finished_handles {
            let _ = handle.join();
        }
        for (_, handle) in cancelled_handles {
            let _ = handle.join();
        }
    }

    fn cancel_pending_activations(&self) {
        let cancelled = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pending_activation_epoch = None;
            let prior = std::mem::take(&mut guard.activation_threads);
            for (flag, _) in &prior {
                flag.store(true, Ordering::SeqCst);
            }
            prior
        };
        // Acquire wake_pair mutex before notify_all to eliminate lost-wakeup races.
        self.notify_waiters();
        for (_, handle) in cancelled {
            let _ = handle.join();
        }
    }

    fn activate_scheduled_sender_key(&self, activation: &ScheduledSenderActivation) {
        {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.stopped {
                return;
            }
            let key_id = InstalledKeyId {
                identity: activation.identity.clone(),
                epoch: activation.epoch,
            };
            if !guard.installed_keys.contains(&key_id) {
                return;
            }
            if guard
                .active_sender_epoch
                .is_some_and(|cur| activation.epoch <= cur)
            {
                return;
            }
        }

        if let Err(err) = self
            .sink
            .activate_sender_key_index(activation.key_index, &activation.identity)
        {
            self.record_failure(OneSayError::response_invalid_with_type(
                format!(
                    "failed to activate scheduled E2EE sender key index {}: {err}",
                    activation.key_index
                ),
                None,
                None,
                "sdk.rtc_encryption",
            ));
            return;
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.stopped
            && guard
                .active_sender_epoch
                .is_none_or(|cur| activation.epoch > cur)
        {
            guard.active_sender_epoch = Some(activation.epoch);
            guard.active_sender_key_index = Some(activation.key_index);
            if guard.pending_activation_epoch == Some(activation.epoch) {
                guard.pending_activation_epoch = None;
            }
        }
    }

    fn wait_interval(&self, duration: Duration, local_cancel: Option<&AtomicBool>) -> bool {
        let is_cancelled = || {
            self.stop_flag.load(Ordering::SeqCst)
                || local_cancel.is_some_and(|f| f.load(Ordering::SeqCst))
        };
        if is_cancelled() {
            return false;
        }
        let deadline = std::time::Instant::now() + duration;
        let (lock, cvar) = &self.wake_pair;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if is_cancelled() {
                return false;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return true;
            }
            let remaining = deadline.duration_since(now);
            let (next_guard, timeout_res) = cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
            if is_cancelled() {
                return false;
            }
            if timeout_res.timed_out() {
                return true;
            }
        }
    }
}

fn validate_media_key_entries(
    entries: &[RTCMediaKeyEntry],
    identity: &str,
) -> Result<Vec<ValidatedKeyEntry>, OneSayError> {
    if identity.is_empty() {
        return Err(OneSayError::response_invalid_with_type(
            "RTC media key publisher identity must not be empty",
            None,
            None,
            "sdk.rtc_encryption",
        ));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.epoch < 0 {
            return Err(OneSayError::response_invalid_with_type(
                "RTC media key epoch must be non-negative",
                None,
                None,
                "sdk.rtc_encryption",
            ));
        }
        if entry.key_index < 0 || i64::from(entry.key_index) >= E2EE_KEYRING_SIZE {
            return Err(OneSayError::response_invalid_with_type(
                "RTC media key index is outside 0..15",
                None,
                None,
                "sdk.rtc_encryption",
            ));
        }
        let expected_idx = (entry.epoch % E2EE_KEYRING_SIZE) as i32;
        if entry.key_index != expected_idx {
            return Err(OneSayError::response_invalid_with_type(
                "RTC media key index does not match epoch % 16",
                None,
                None,
                "sdk.rtc_encryption",
            ));
        }
        let starts_at = parse_rfc3339_utc(&entry.starts_at).map_err(|_| {
            OneSayError::response_invalid_with_type(
                "RTC media key starts_at is not valid RFC 3339",
                None,
                None,
                "sdk.rtc_encryption",
            )
        })?;
        let ends_at = parse_rfc3339_utc(&entry.ends_at).map_err(|_| {
            OneSayError::response_invalid_with_type(
                "RTC media key ends_at is not valid RFC 3339",
                None,
                None,
                "sdk.rtc_encryption",
            )
        })?;
        if ends_at <= starts_at {
            return Err(OneSayError::response_invalid_with_type(
                "RTC media key ends_at must be after starts_at",
                None,
                None,
                "sdk.rtc_encryption",
            ));
        }
        let mut decoded = base64_decode_std(&entry.key).map_err(|_| {
            OneSayError::response_invalid_with_type(
                "RTC media key material must decode to 32 bytes",
                None,
                None,
                "sdk.rtc_encryption",
            )
        })?;
        if decoded.len() != E2EE_MEDIA_KEY_BYTE_LENGTH {
            zeroize_vec(&mut decoded);
            return Err(OneSayError::response_invalid_with_type(
                "RTC media key material must decode to 32 bytes",
                None,
                None,
                "sdk.rtc_encryption",
            ));
        }
        out.push(ValidatedKeyEntry {
            identity: identity.to_string(),
            epoch: entry.epoch,
            key_index: entry.key_index as u32,
            starts_at,
            raw_key: decoded,
        });
    }
    Ok(out)
}
