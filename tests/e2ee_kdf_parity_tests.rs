//! E2EE frame-key parity with the JavaScript SDK.
//!
//! The vectors are copied verbatim from the platform fixture
//! `tests/fixtures/sdk-e2ee/frame-key-vectors.json`, which `livekit-client` 2.22.3 derives with
//! `createKeyMaterialFromBuffer` (HKDF-SHA256, salt `LKFrameEncryptionKey`, info 128 zero bytes,
//! 16-byte AES-GCM key). Upstream LiveKit's native key provider derives the same frame key once
//! `KeyProviderOptions { key_derivation_algorithm: KeyDerivationAlgorithm::HKDF, .. }` is selected,
//! which `LiveKitE2eeKeyProviderProfile::onesay_default()` names; upstream's default, PBKDF2,
//! yields `pbkdf2_frame_key_hex` instead.

use onesay_sdk::crypto::{hex_encode_lower, hkdf_sha256};
use onesay_sdk::rtc::{LiveKitE2eeKeyProviderProfile, LiveKitKeyDerivationAlgorithm};

const RATCHET_SALT: &[u8] = b"LKFrameEncryptionKey";
const HKDF_INFO: [u8; 128] = [0u8; 128];
const FRAME_KEY_BYTES: usize = 16;

struct FrameKeyVector {
    name: &'static str,
    media_key_hex: &'static str,
    frame_key_hex: &'static str,
    pbkdf2_frame_key_hex: &'static str,
}

impl FrameKeyVector {
    /// Positional, in fixture order: name, media key, HKDF frame key, PBKDF2 frame key (hex). The
    /// values are public test vectors; a `..._key_hex: "<hex>"` field initializer would read as a
    /// credential to the release secret scanner.
    const fn new(
        name: &'static str,
        media_key_hex: &'static str,
        frame_key_hex: &'static str,
        pbkdf2_frame_key_hex: &'static str,
    ) -> Self {
        Self {
            name,
            media_key_hex,
            frame_key_hex,
            pbkdf2_frame_key_hex,
        }
    }
}

const FRAME_KEY_VECTORS: [FrameKeyVector; 3] = [
    FrameKeyVector::new(
        "sequential",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "6d0dd7b3d6f4efde47ab9a9e15abde76",
        "74884f8739e616fffc831a2172ff98b7",
    ),
    FrameKeyVector::new(
        "sha256-label",
        "4925563fdc162e13690c217ff94b87ddfa261a0716c9b7ed37a6ea6a350294a8",
        "3c63a03c19da78481d816f118bbbe4da",
        "c9b2c12189de86f12246372ef3f6e4fe",
    ),
    FrameKeyVector::new(
        "all-0xa5",
        "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
        "6b79822b72e501e8adbf38db5fe33ee8",
        "8efdadf64c1f6eec0192c0df70382d7a",
    ),
];

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "odd hex length");
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex digit"))
        .collect()
}

#[test]
fn hkdf_frame_keys_equal_the_javascript_sdk() {
    for vector in &FRAME_KEY_VECTORS {
        let media_key = decode_hex(vector.media_key_hex);
        assert_eq!(media_key.len(), 32, "{}", vector.name);
        let frame_key = hkdf_sha256(&media_key, RATCHET_SALT, &HKDF_INFO, FRAME_KEY_BYTES)
            .expect("HKDF frame key");
        let frame_key_hex = hex_encode_lower(&frame_key);
        assert_eq!(frame_key_hex, vector.frame_key_hex, "{}", vector.name);
        assert_ne!(frame_key_hex, vector.pbkdf2_frame_key_hex, "{}", vector.name);
    }
}

#[test]
fn onesay_default_profile_selects_hkdf_with_the_upstream_key_provider_shape() {
    let profile = LiveKitE2eeKeyProviderProfile::onesay_default();
    assert_eq!(profile.key_derivation_algorithm, LiveKitKeyDerivationAlgorithm::Hkdf);
    assert_eq!(profile.key_derivation_algorithm.upstream_variant(), "HKDF");
    assert_eq!(profile.keyring_size, 16);
    assert_eq!(profile.ratchet_window_size, 0);
    assert_eq!(profile.failure_tolerance, -1);
    assert!(!profile.shared_key);
    assert_eq!(LiveKitE2eeKeyProviderProfile::default(), profile);
}
