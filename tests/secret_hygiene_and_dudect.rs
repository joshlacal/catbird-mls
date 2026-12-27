//! Secret hygiene, Zeroize-on-Drop, SQLCipher `PRAGMA secure_delete = ON` +
//! `sqlcipher_export` page scan canaries, tracing/Debug/Display/FFI error
//! leak checks, and Reparaz et al. `dudect` Welch's two-sample t-test suite
//! for `catbird_mls`.

#![cfg(feature = "labyrinth")]

use std::mem::MaybeUninit;
use std::ptr::{drop_in_place, read_volatile};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use catbird_mls::circles::error::CircleError;
use catbird_mls::circles::keys::OpenedCircleKey;
use catbird_mls::circles::post::{
    derive_post_key, open_post, seal_post, CircleMediaKey, CirclePostHeader, CirclePostPayload,
};
use catbird_mls::client::invite_link::AdminInviteLinkSecretRecord;
use catbird_mls::ffi::circle_story_ffi::{
    CircleStoryOpenRequest, CircleStoryPicture, CircleStorySealRequest, CircleStorySealResult,
};
use catbird_mls::ffi::circles_ffi::{
    CircleFfiError, CircleKeyOpenResult, CirclePostOpenRequest, CirclePostSealRequest,
};
use catbird_mls::field_encryption::{compute_entry_hmac, verify_entry_hmac};
use catbird_mls::labyrinth::mac_gate::{
    verify_mek_conversation_binding, AtprotoSpaceMacVerifier, BoundMekContext, SharedSecretLookup,
};
use catbird_mls::labyrinth::space::{
    LabyrinthSpaceRequest, LabyrinthSpaceResponse, SpaceResponseMacVerifier,
};
use catbird_mls::messaging::receive::{verify_archive_commitment, PrivateMessageAadEnvelope};
use catbird_mls::storage::driver_native::{
    derive_sqlcipher_96hex_key_spec, MlsAccountDb, OpenMode, RusqliteKvBackend,
};
use catbird_mls::storage::openmls_kv::{KvBackend, SCOPE_PSK};
use catbird_mls::storage::queries::{LabyrinthQueueRow, MessageRow};
use labyrinth::mailbox::MailboxKeys;
use labyrinth::mek::{Mek, MekProvenance};
use labyrinth_protocol::receipt::verify_archived_item_commitment;
use rand::RngCore;
use rusqlite::Connection;
use tracing::field::{Field, Visit};
use tracing::span;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// ---------------------------------------------------------------------------
// Reparaz et al. `dudect` online Welch's two-sample t-test
// ---------------------------------------------------------------------------

#[inline(always)]
fn read_timer_ticks() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let val: u64;
        core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) val, options(nostack, nomem));
        val
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        use std::time::Instant;
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let epoch = EPOCH.get_or_init(Instant::now);
        epoch.elapsed().as_nanos() as u64
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bit(&mut self) -> usize {
        (self.next_u64() & 1) as usize
    }
}

#[derive(Clone, Default)]
struct OnlineClassStats {
    n: f64,
    mean: f64,
    m2: f64,
}

impl OnlineClassStats {
    #[inline]
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let delta = x - self.mean;
        self.mean += delta / self.n;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    fn variance(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

#[derive(Clone, Default)]
struct WelchAccumulator {
    c0: OnlineClassStats,
    c1: OnlineClassStats,
}

impl WelchAccumulator {
    fn push(&mut self, class: usize, x: f64) {
        if class == 0 {
            self.c0.push(x);
        } else {
            self.c1.push(x);
        }
    }

    fn t_stat(&self) -> f64 {
        if self.c0.n < 10.0 || self.c1.n < 10.0 {
            return 0.0;
        }
        let s0 = self.c0.variance() / self.c0.n;
        let s1 = self.c1.variance() / self.c1.n;
        let denom = (s0 + s1).sqrt();
        if denom == 0.0 || !denom.is_finite() {
            0.0
        } else {
            (self.c0.mean - self.c1.mean) / denom
        }
    }
}

#[derive(Debug, Clone)]
struct DudectReport {
    name: &'static str,
    n0: usize,
    n1: usize,
    t_full: f64,
    max_abs_t_core: f64,
    max_abs_t_all: f64,
    cropped_t: Vec<(f64, f64)>,
}

fn run_dudect<F0, F1>(
    name: &'static str,
    warmup_pairs: usize,
    calibration_samples: usize,
    total_samples: usize,
    seed: u64,
    mut class0: F0,
    mut class1: F1,
) -> DudectReport
where
    F0: FnMut(),
    F1: FnMut(),
{
    let mut rng = SplitMix64(seed);
    for _ in 0..warmup_pairs {
        if rng.next_bit() == 0 {
            class0();
            class1();
        } else {
            class1();
            class0();
        }
    }

    let mut cal_vals = Vec::with_capacity(calibration_samples);
    let mut cal_classes = Vec::with_capacity(calibration_samples);
    for _ in 0..calibration_samples {
        let cls = rng.next_bit();
        let t0 = read_timer_ticks();
        if cls == 0 {
            class0();
        } else {
            class1();
        }
        let t1 = read_timer_ticks();
        let dt = t1.saturating_sub(t0) as f64;
        cal_vals.push(dt);
        cal_classes.push(cls);
    }

    let mut sorted = cal_vals.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let quantiles = [0.90_f64, 0.75, 0.50, 0.25, 0.10];
    let thresholds: Vec<(f64, f64)> = quantiles
        .iter()
        .map(|&q| {
            let idx = ((sorted.len() as f64) * q).floor() as usize;
            let idx = idx.min(sorted.len().saturating_sub(1));
            (q, sorted[idx])
        })
        .collect();

    let mut full = WelchAccumulator::default();
    let mut cropped: Vec<WelchAccumulator> = vec![WelchAccumulator::default(); thresholds.len()];

    for (&dt, &cls) in cal_vals.iter().zip(cal_classes.iter()) {
        full.push(cls, dt);
        for (i, &(_, limit)) in thresholds.iter().enumerate() {
            if dt <= limit {
                cropped[i].push(cls, dt);
            }
        }
    }

    for _ in calibration_samples..total_samples {
        let cls = rng.next_bit();
        let t0 = read_timer_ticks();
        if cls == 0 {
            class0();
        } else {
            class1();
        }
        let t1 = read_timer_ticks();
        let dt = t1.saturating_sub(t0) as f64;
        full.push(cls, dt);
        for (i, &(_, limit)) in thresholds.iter().enumerate() {
            if dt <= limit {
                cropped[i].push(cls, dt);
            }
        }
    }

    let t_full = full.t_stat();
    let mut max_abs_t_core = t_full.abs();
    let mut max_abs_t_all = t_full.abs();
    let mut cropped_t = Vec::with_capacity(thresholds.len());
    for ((q, _), acc) in thresholds.iter().zip(cropped.iter()) {
        let t = acc.t_stat();
        // Guard against Apple Silicon 24 MHz cntvct_el0 tick-quantization collapse where
        // cropped low percentiles land on <= 2 discrete integer ticks (variance < 1.0).
        if acc.c0.n >= 200.0
            && acc.c1.n >= 200.0
            && acc.c0.variance() >= 1.0
            && acc.c1.variance() >= 1.0
        {
            max_abs_t_all = max_abs_t_all.max(t.abs());
            if *q <= 0.50 {
                max_abs_t_core = max_abs_t_core.max(t.abs());
            }
        }
        cropped_t.push((*q, t));
    }

    let report = DudectReport {
        name,
        n0: full.c0.n as usize,
        n1: full.c1.n as usize,
        t_full,
        max_abs_t_core,
        max_abs_t_all,
        cropped_t,
    };
    println!(
        "[dudect][catbird-mls] {}: n0={} n1={} t_full={:.4} max_|t|_core={:.4} max_|t|_all={:.4} cropped={:?}",
        report.name,
        report.n0,
        report.n1,
        report.t_full,
        report.max_abs_t_core,
        report.max_abs_t_all,
        report.cropped_t
    );
    report
}

const DUDECT_THRESHOLD: f64 = 4.5;

fn dudect_ci_enabled() -> bool {
    std::env::var("CATBIRD_RUN_DUDECT_CI").as_deref() == Ok("1")
}

fn assert_constant_time<F0, F1>(
    name: &'static str,
    warmup_pairs: usize,
    calibration_samples: usize,
    total_samples: usize,
    seed: u64,
    mut class0: F0,
    mut class1: F1,
) where
    F0: FnMut(),
    F1: FnMut(),
{
    if !dudect_ci_enabled() {
        class0();
        class1();
        return;
    }
    let r1 = run_dudect(
        name,
        warmup_pairs,
        calibration_samples,
        total_samples,
        seed,
        &mut class0,
        &mut class1,
    );
    if cfg!(not(debug_assertions)) && r1.max_abs_t_core > DUDECT_THRESHOLD {
        let r2 = run_dudect(
            name,
            warmup_pairs,
            calibration_samples,
            total_samples,
            seed ^ 0xA5A5_5A5A_F0F0_0F0F,
            &mut class0,
            &mut class1,
        );
        assert!(
            r2.max_abs_t_core <= DUDECT_THRESHOLD,
            "dudect detected potential timing leak in `{name}`: pass1 max|t|_core={:.4}, pass2 max|t|_core={:.4} (threshold={DUDECT_THRESHOLD})",
            r1.max_abs_t_core,
            r2.max_abs_t_core
        );
    }
}

#[test]
fn dudect_negative_control_detects_early_exit_leak() {
    let target = vec![0x5Cu8; 4096];
    let mut early = target.clone();
    early[0] ^= 0x01;
    let mut late = target.clone();
    late[4095] ^= 0x01;

    #[inline(never)]
    fn vartime_eq(a: &[u8], b: &[u8]) -> bool {
        for i in 0..a.len() {
            if a[i] != b[i] {
                return false;
            }
        }
        true
    }

    if !dudect_ci_enabled() {
        assert!(vartime_eq(&target, &target));
        assert!(!vartime_eq(&target, &early));
        assert!(!vartime_eq(&target, &late));
        return;
    }

    let report = run_dudect(
        "negative_control_vartime_slice_eq_4096",
        250,
        2_000,
        10_000,
        0x3333_4444_5555_6666,
        || {
            for _ in 0..64 {
                std::hint::black_box(vartime_eq(
                    std::hint::black_box(&target),
                    std::hint::black_box(&early),
                ));
            }
        },
        || {
            for _ in 0..64 {
                std::hint::black_box(vartime_eq(
                    std::hint::black_box(&target),
                    std::hint::black_box(&late),
                ));
            }
        },
    );
    assert!(
        report.max_abs_t_all > 50.0,
        "dudect negative control must flag early-exit slice comparison (got t_full={:.4}, max|t|_all={:.4})",
        report.t_full,
        report.max_abs_t_all
    );
}

#[test]
fn dudect_i13_archive_commitment_and_mac_comparisons() {
    // 1. PrivateMessageAadEnvelope::verify_payload (early-byte mismatch vs late-byte mismatch)
    let frame_nonce = [0x4Au8; 32];
    let payload = br#"{"text":"i13 dudect payload"}"#;
    let env_valid = PrivateMessageAadEnvelope::for_payload(&frame_nonce, payload);
    let mut env_early = env_valid.clone();
    env_early.archive_commitment[0] ^= 0x01;
    let mut env_late = env_valid.clone();
    env_late.archive_commitment[31] ^= 0x01;

    assert_constant_time(
        "I13::PrivateMessageAadEnvelope::verify_payload",
        300,
        3_000,
        20_000,
        0x2026_1213_1001,
        || {
            let probe = std::hint::black_box(&env_early).clone();
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(probe.verify_payload(&frame_nonce, payload));
            }
        },
        || {
            let probe = std::hint::black_box(&env_late).clone();
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(probe.verify_payload(&frame_nonce, payload));
            }
        },
    );

    // 2. messaging::receive::verify_archive_commitment (early-byte vs late-byte mismatch)
    let convo_id = "11111111-1111-4111-8111-111111111111";
    let group_id = [0x22u8; 32];
    let message_id = "22222222-2222-4222-8222-222222222222";
    let expected = catbird_mls::messaging::receive::compute_archive_commitment(
        convo_id,
        &group_id,
        message_id,
        payload,
        1_700_000_000_000,
    );
    let mut exp_early = expected;
    exp_early[0] ^= 0x01;
    let mut exp_late = expected;
    exp_late[31] ^= 0x01;

    assert_constant_time(
        "I13::verify_archive_commitment",
        300,
        3_000,
        20_000,
        0x2026_1213_1002,
        || {
            let probe = *std::hint::black_box(&exp_early);
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(verify_archive_commitment(
                    probe,
                    convo_id,
                    &group_id,
                    message_id,
                    payload,
                    1_700_000_000_000,
                ));
            }
        },
        || {
            let probe = *std::hint::black_box(&exp_late);
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(verify_archive_commitment(
                    probe,
                    convo_id,
                    &group_id,
                    message_id,
                    payload,
                    1_700_000_000_000,
                ));
            }
        },
    );

    // 3. labyrinth_protocol::receipt::verify_archived_item_commitment
    let sk = p256::ecdsa::SigningKey::from_slice(&[0x33u8; 32]).unwrap();
    let commitment = labyrinth_protocol::receipt::compute_archive_commitment(&frame_nonce, payload);
    let seq_payload = labyrinth_protocol::receipt::SequencerReceiptPayload {
        sequencer_did: "did:web:seq.example".into(),
        conversation_id: convo_id.into(),
        group_id: group_id.to_vec(),
        epoch: 1,
        sender_device_did_url: "did:plc:alice#dev1".into(),
        entry_id: message_id.into(),
        archive_commitment: commitment,
        seq: 1,
        issued_at_ms: 1_700_000_000_000,
    };
    let signed = labyrinth_protocol::receipt::sign_sequencer_receipt(
        &sk,
        "did:web:seq.example#mls-receipt-1",
        &seq_payload,
    )
    .unwrap();
    let mut nonce_early = frame_nonce;
    nonce_early[0] ^= 0x01;
    let mut nonce_late = frame_nonce;
    nonce_late[31] ^= 0x01;

    assert_constant_time(
        "I13::verify_archived_item_commitment",
        300,
        3_000,
        20_000,
        0x2026_1213_1003,
        || {
            let probe = *std::hint::black_box(&nonce_early);
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(verify_archived_item_commitment(
                    std::hint::black_box(&signed),
                    probe,
                    payload,
                ));
            }
        },
        || {
            let probe = *std::hint::black_box(&nonce_late);
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(verify_archived_item_commitment(
                    std::hint::black_box(&signed),
                    probe,
                    payload,
                ));
            }
        },
    );

    // 4. field_encryption::verify_entry_hmac (early-byte vs late-byte mismatch)
    let root_key = [0x88u8; 32];
    let hmac_valid = compute_entry_hmac(&root_key, convo_id, None, message_id, payload).unwrap();
    let mut hmac_early = hmac_valid;
    hmac_early[0] ^= 0x01;
    let mut hmac_late = hmac_valid;
    hmac_late[31] ^= 0x01;

    assert_constant_time(
        "field_encryption::verify_entry_hmac",
        300,
        3_000,
        20_000,
        0x2026_1213_1004,
        || {
            let probe = *std::hint::black_box(&hmac_early);
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(verify_entry_hmac(
                    &root_key, convo_id, None, message_id, payload, probe,
                ));
            }
        },
        || {
            let probe = *std::hint::black_box(&hmac_late);
            let probe = std::hint::black_box(&probe);
            for _ in 0..16 {
                let _ = std::hint::black_box(verify_entry_hmac(
                    &root_key, convo_id, None, message_id, payload, probe,
                ));
            }
        },
    );

    // 5. mac_gate::verify_mek_conversation_binding (equal-length mismatch byte 0 vs byte 31)
    let mek = Mek::from_secret(
        Zeroizing::new([0x44u8; 32]),
        [0x11u8; 32],
        MekProvenance::Unsent,
    );
    let expected_ctx = BoundMekContext {
        conversation_id: convo_id.to_owned(),
        group_id: group_id.to_vec(),
    };
    let mut gid_early = group_id;
    gid_early[0] ^= 0x01;
    let mut gid_late = group_id;
    gid_late[31] ^= 0x01;

    assert_constant_time(
        "mac_gate::verify_mek_conversation_binding",
        500,
        5_000,
        40_000,
        0x2026_1213_1005,
        || {
            let probe = *std::hint::black_box(&gid_early);
            let probe = std::hint::black_box(&probe);
            for _ in 0..4 {
                let _ = std::hint::black_box(verify_mek_conversation_binding(
                    &mek,
                    convo_id,
                    probe,
                    &expected_ctx,
                ));
            }
        },
        || {
            let probe = *std::hint::black_box(&gid_late);
            let probe = std::hint::black_box(&probe);
            for _ in 0..4 {
                let _ = std::hint::black_box(verify_mek_conversation_binding(
                    &mek,
                    convo_id,
                    probe,
                    &expected_ctx,
                ));
            }
        },
    );

    // 6. Gate 7 AtprotoSpaceMacVerifier::verify_space_response (RFC 9421 HMAC tag early vs late mismatch)
    struct StaticMacLookup([u8; 32], String);
    impl SharedSecretLookup for StaticMacLookup {
        fn shared_secret_for_space(&self, _space_uri: &str) -> Option<[u8; 32]> {
            Some(self.0)
        }
        fn key_share_for_space(&self, _space_uri: &str) -> Option<String> {
            Some(self.1.clone())
        }
    }
    let space_uri = "at:space/did:plc:alice/blue.catbird.partridge.mailbox/self";
    let key_share = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
    let secret = [0x91u8; 32];
    let verifier =
        AtprotoSpaceMacVerifier::new(Arc::new(StaticMacLookup(secret, key_share.into())));
    let record_uri = format!("{space_uri}/blue.catbird.partridge.epoch/000000000000");
    let cid_str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let hdrs = petrel_spaces::mac_header::sign_record_mac(
        &secret,
        &petrel_core::AtUri::parse(&record_uri).expect("valid record uri"),
        &petrel_core::Cid::parse(cid_str).expect("valid cid"),
        key_share,
    )
    .expect("sign_record_mac");
    let valid_mac = hdrs.mac;
    let mac_req = LabyrinthSpaceRequest {
        nsid: "com.atproto.space.getRecord".into(),
        method: "GET".into(),
        path: format!("/xrpc/com.atproto.space.getRecord?space={space_uri}"),
        body: None,
        content_type: None,
        headers: vec![],
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "uri": record_uri,
        "cid": cid_str,
    }))
    .unwrap();
    let valid_resp = LabyrinthSpaceResponse {
        status: 200,
        content_type: Some("application/json".into()),
        body: body.clone(),
        headers: vec![
            (
                "Atproto-Space-Record".into(),
                hdrs.covered_signature.clone(),
            ),
            ("Signature-Input".into(), hdrs.signature_input.clone()),
            ("Signature".into(), hdrs.signature.clone()),
        ],
    };
    verifier
        .verify_space_response(&mac_req, &valid_resp)
        .expect("valid Gate 7 MAC must verify");

    let mut tag0 = valid_mac;
    tag0[0] ^= 0x01;
    let mut tag1 = valid_mac;
    tag1[31] ^= 0x01;
    let sig0 = format!("mac=:{}:", STANDARD.encode(tag0));
    let sig1 = format!("mac=:{}:", STANDARD.encode(tag1));

    // Use a pool of responses per class so neither class benefits from a single lucky cache line.
    let pool_len = 256usize;
    let pool0: Vec<LabyrinthSpaceResponse> = (0..pool_len)
        .map(|_| LabyrinthSpaceResponse {
            status: 200,
            content_type: Some("application/json".into()),
            body: body.clone(),
            headers: vec![
                (
                    "Atproto-Space-Record".into(),
                    hdrs.covered_signature.clone(),
                ),
                ("Signature-Input".into(), hdrs.signature_input.clone()),
                ("Signature".into(), sig0.clone()),
            ],
        })
        .collect();
    let pool1: Vec<LabyrinthSpaceResponse> = (0..pool_len)
        .map(|_| LabyrinthSpaceResponse {
            status: 200,
            content_type: Some("application/json".into()),
            body: body.clone(),
            headers: vec![
                (
                    "Atproto-Space-Record".into(),
                    hdrs.covered_signature.clone(),
                ),
                ("Signature-Input".into(), hdrs.signature_input.clone()),
                ("Signature".into(), sig1.clone()),
            ],
        })
        .collect();
    tag0.zeroize();
    tag1.zeroize();
    let err0 = verifier
        .verify_space_response(&mac_req, &pool0[0])
        .unwrap_err();
    let err1 = verifier
        .verify_space_response(&mac_req, &pool1[0])
        .unwrap_err();
    assert!(err0.contains("Space MAC verification failed"), "{err0}");
    assert!(err1.contains("Space MAC verification failed"), "{err1}");

    let mut p0_idx = 0usize;
    let mut p1_idx = 0usize;
    assert_constant_time(
        "mac_gate::AtprotoSpaceMacVerifier::verify_space_response",
        250,
        2_000,
        12_000,
        0x2026_1213_1006,
        || {
            let r = &pool0[p0_idx & (pool_len - 1)];
            p0_idx += 1;
            let _ = std::hint::black_box(
                verifier
                    .verify_space_response(std::hint::black_box(&mac_req), std::hint::black_box(r)),
            );
        },
        || {
            let r = &pool1[p1_idx & (pool_len - 1)];
            p1_idx += 1;
            let _ = std::hint::black_box(
                verifier
                    .verify_space_response(std::hint::black_box(&mac_req), std::hint::black_box(r)),
            );
        },
    );
}

// ---------------------------------------------------------------------------
// Zeroize on Drop Tests (`read_volatile` + `ZeroizeOnDrop`)
// ---------------------------------------------------------------------------

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

unsafe fn read_slot_bytes<T>(slot: &MaybeUninit<T>) -> Vec<u8> {
    let ptr = slot.as_ptr() as *const u8;
    let len = std::mem::size_of::<T>();
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(unsafe { read_volatile(ptr.add(i)) });
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

unsafe fn verify_vec_zeroized_on_call<F: FnOnce()>(buf_ptr: *const u8, len: usize, f: F) {
    assert!(len > 0);
    f();
    for i in 0..len {
        assert_eq!(
            unsafe { read_volatile(buf_ptr.add(i)) },
            0u8,
            "byte at offset {i} was not zeroized"
        );
    }
}

#[test]
fn zeroize_on_drop_scrubs_circle_key_and_ffi_carriers() {
    assert_zeroize_on_drop::<OpenedCircleKey>();
    assert_zeroize_on_drop::<CircleKeyOpenResult>();
    assert_zeroize_on_drop::<CirclePostSealRequest>();
    assert_zeroize_on_drop::<CirclePostOpenRequest>();
    assert_zeroize_on_drop::<CircleStoryPicture>();
    assert_zeroize_on_drop::<CircleStorySealRequest>();
    assert_zeroize_on_drop::<CircleStorySealResult>();
    assert_zeroize_on_drop::<CircleStoryOpenRequest>();

    // 1. OpenedCircleKey: drop_in_place + read_volatile over struct slot
    let circle_key_canary = [0x9Du8; 32];
    let mut slot = MaybeUninit::new(OpenedCircleKey {
        key: circle_key_canary,
        circle_id: "3kcirclezeroize".into(),
        key_version: 3,
    });
    unsafe {
        let before = read_slot_bytes(&slot);
        assert!(contains_subslice(&before, &circle_key_canary));
        drop_in_place(slot.as_mut_ptr());
        let after = read_slot_bytes(&slot);
        assert!(!contains_subslice(&after, &circle_key_canary));
    }

    // 2. CircleKeyOpenResult: Zeroize scrubs heap backing buffer via read_volatile
    let mut open_res = CircleKeyOpenResult {
        circle_key: vec![0x7Eu8; 32],
        circle_id: "3kcircleopenres".into(),
        key_version: 2,
    };
    let ptr = open_res.circle_key.as_ptr();
    let cap = open_res.circle_key.capacity();
    unsafe {
        verify_vec_zeroized_on_call(ptr, cap, || open_res.zeroize());
    }

    // 3. CirclePostSealRequest: scrubs circle_key AND payload_json
    let mut seal_req = CirclePostSealRequest {
        circle_id: "3kcircle".into(),
        key_version: 1,
        circle_key: vec![0x6Bu8; 32],
        post_uri: "at://did:plc:alice/blue.catbird.circle.post/3kpost".into(),
        author_did: "did:plc:alice".into(),
        created_at: "2026-12-13T00:00:00Z".into(),
        payload_json: "{\"post\":{\"text\":\"CANARY_SEAL_PLAINTEXT_SECRET_1234\"}}".into(),
        reply_json: None,
        attachments_json: vec![],
    };
    let key_ptr = seal_req.circle_key.as_ptr();
    let key_cap = seal_req.circle_key.capacity();
    let payload_ptr = seal_req.payload_json.as_ptr();
    let payload_cap = seal_req.payload_json.capacity();
    unsafe {
        seal_req.zeroize();
        for i in 0..key_cap {
            assert_eq!(read_volatile(key_ptr.add(i)), 0);
        }
        for i in 0..payload_cap {
            assert_eq!(read_volatile(payload_ptr.add(i)), 0);
        }
    }

    // 4. CirclePostOpenRequest: scrubs circle_key
    let mut open_req = CirclePostOpenRequest {
        record_json: "{}".into(),
        post_uri: "at://did:plc:alice/blue.catbird.circle.post/3kpost".into(),
        author_did: "did:plc:alice".into(),
        circle_key: vec![0x5Au8; 32],
        author_epoch_json: "{}".into(),
    };
    let open_key_ptr = open_req.circle_key.as_ptr();
    let open_key_cap = open_req.circle_key.capacity();
    unsafe {
        verify_vec_zeroized_on_call(open_key_ptr, open_key_cap, || open_req.zeroize());
    }

    // 5. CircleMediaKey & AdminInviteLinkSecretRecord
    let mut media_key = CircleMediaKey {
        cid: "bafkrei".into(),
        key: vec![0x3Fu8; 32],
        iv: vec![0x2Eu8; 24],
        sha256: "00".repeat(32),
        mime_type: "image/jpeg".into(),
        alt: None,
        width: None,
        height: None,
    };
    let mk_ptr = media_key.key.as_ptr();
    let mk_cap = media_key.key.capacity();
    let miv_ptr = media_key.iv.as_ptr();
    let miv_cap = media_key.iv.capacity();
    unsafe {
        media_key.zeroize();
        for i in 0..mk_cap {
            assert_eq!(read_volatile(mk_ptr.add(i)), 0);
        }
        for i in 0..miv_cap {
            assert_eq!(read_volatile(miv_ptr.add(i)), 0);
        }
    }

    let mut inv_rec = AdminInviteLinkSecretRecord::new(
        "11111111-1111-4111-8111-111111111111".into(),
        "22222222-2222-4222-8222-222222222222".into(),
        "did:web:sequencer.catbird.blue".into(),
        &[0x81u8; 32],
        "2026-12-13T00:00:00Z".into(),
    )
    .unwrap();
    let inv_ptr = inv_rec.invite_secret_b64.as_ptr();
    let inv_cap = inv_rec.invite_secret_b64.capacity();
    unsafe {
        verify_vec_zeroized_on_call(inv_ptr, inv_cap, || inv_rec.zeroize());
    }

    // 6. Stories: the picture's key and iv, and the service's half.
    let mut picture = CircleStoryPicture {
        cid: "bafkrei".into(),
        key: vec![0x4Eu8; 32],
        iv: vec![0x5Du8; 12],
        sha256: "00".repeat(32),
        mime_type: "image/jpeg".into(),
        alt: Some("CANARY_STORY_ALT_SECRET".into()),
        width: None,
        height: None,
    };
    fn picture_secrets(picture: &CircleStoryPicture) -> [(*const u8, usize); 2] {
        [
            (picture.key.as_ptr(), picture.key.capacity()),
            (picture.iv.as_ptr(), picture.iv.capacity()),
        ]
    }
    let secrets = picture_secrets(&picture);
    picture.zeroize();
    // Its memory is wiped and then freed, so it can't be read here.
    assert_eq!(picture.alt, None);
    for (ptr, cap) in secrets {
        unsafe { verify_vec_zeroized_on_call(ptr, cap, || ()) };
    }

    let mut story_res = CircleStorySealResult {
        sealed_json: "{}".into(),
        service_half: vec![0x6Cu8; 32],
        service_half_commitment: vec![0; 32],
        author_epoch_head: vec![0; 32],
        recipient_dids: vec![],
        unapproved: vec![],
        missing: vec![],
        excluded_dids: vec![],
        excluded_reasons: vec![],
        unreachable_dids: vec![],
    };
    let (ptr, cap) = (
        story_res.service_half.as_ptr(),
        story_res.service_half.capacity(),
    );
    unsafe { verify_vec_zeroized_on_call(ptr, cap, || story_res.zeroize()) };

    let mut story_open = CircleStoryOpenRequest {
        sealed_json: "{}".into(),
        circle_id: "3kcircle".into(),
        space_uri: "at:space/did:plc:alice/blue.catbird.circle.encrypted/3kcircle".into(),
        story_uri: "at://did:plc:alice/example.test.story/3kstory".into(),
        author_did: "did:plc:alice".into(),
        created_at: "2026-12-13T00:00:00.000Z".into(),
        expires_at: "2026-12-14T00:00:00.000Z".into(),
        service_half: vec![0x7Bu8; 32],
        now_ms: 0,
    };
    let (ptr, cap) = (
        story_open.service_half.as_ptr(),
        story_open.service_half.capacity(),
    );
    unsafe { verify_vec_zeroized_on_call(ptr, cap, || story_open.zeroize()) };
}

// ---------------------------------------------------------------------------
// SQLCipher Storage Canary (`PRAGMA secure_delete = ON` + WAL Checkpoint +
// raw .db/.wal/.shm scan + `sqlcipher_export` plaintext page scan)
// ---------------------------------------------------------------------------

struct Canary {
    label: &'static str,
    raw: [u8; 64],
    hex_lower: String,
    hex_upper: String,
    b64_std: String,
    b64_url: String,
}

impl Canary {
    fn random(label: &'static str) -> Self {
        let mut raw = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut raw);
        let hex_lower = hex::encode(raw);
        let hex_upper = hex_lower.to_uppercase();
        let b64_std = STANDARD.encode(raw);
        let b64_url = URL_SAFE_NO_PAD.encode(raw);
        Self {
            label,
            raw,
            hex_lower,
            hex_upper,
            b64_std,
            b64_url,
        }
    }

    fn count_in_bytes(&self, haystack: &[u8]) -> usize {
        let mut hits = 0usize;
        for needle in [
            self.raw.as_slice(),
            self.hex_lower.as_bytes(),
            self.hex_upper.as_bytes(),
            self.b64_std.as_bytes(),
            self.b64_url.as_bytes(),
        ] {
            hits += haystack
                .windows(needle.len())
                .filter(|w| *w == needle)
                .count();
        }
        hits
    }
}

fn export_sqlcipher_plaintext(
    encrypted_db_path: &std::path::Path,
    db_key_32: &[u8; 32],
    plaintext_out_path: &std::path::Path,
) {
    if plaintext_out_path.exists() {
        let _ = std::fs::remove_file(plaintext_out_path);
    }
    let key_spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(db_key_32));
    let conn = Connection::open(encrypted_db_path).expect("open encrypted db for export");
    conn.execute_batch(&format!(
        "PRAGMA key = \"{}\";\n\
         PRAGMA cipher_plaintext_header_size = 32;",
        key_spec.as_str()
    ))
    .expect("unlock SQLCipher container");
    let out_escaped = plaintext_out_path
        .to_str()
        .expect("utf8 path")
        .replace('\'', "''");
    conn.execute_batch(&format!(
        "ATTACH DATABASE '{out_escaped}' AS plaintext KEY '';\n\
         SELECT sqlcipher_export('plaintext');\n\
         DETACH DATABASE plaintext;"
    ))
    .expect("sqlcipher_export to plaintext db");
}

#[test]
fn sqlcipher_storage_canary_secure_delete_and_wal_checkpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("canary_account.db");
    let wal_path = dir.path().join("canary_account.db-wal");
    let shm_path = dir.path().join("canary_account.db-shm");
    let pre_plain = dir.path().join("pre_delete_plaintext.db");
    let post_plain = dir.path().join("post_delete_plaintext.db");

    let mut db_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut db_key);

    let c_messages = Canary::random("messages");
    let c_openmls_kv = Canary::random("openmls_kv");
    let c_epoch_secrets = Canary::random("epoch_secrets");
    let c_pending_ops = Canary::random("pending_ops");
    let c_labyrinth_queue = Canary::random("labyrinth_queue");
    let all_canaries = [
        &c_messages,
        &c_openmls_kv,
        &c_epoch_secrets,
        &c_pending_ops,
        &c_labyrinth_queue,
    ];

    let db = MlsAccountDb::open_native(&db_path, &db_key, OpenMode::App).expect("open_native");
    let (secure_delete, journal_mode): (i64, String) = db
        .read_tx(|tx| {
            let sd: i64 = tx
                .conn()
                .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
                .unwrap();
            let jm: String = tx
                .conn()
                .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
                .unwrap();
            Ok((sd, jm))
        })
        .expect("read pragmas");
    assert_eq!(secure_delete, 1, "PRAGMA secure_delete must be ON");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let convo_id = "canary-convo-1";
    let group_id = b"canary-group-0001".to_vec();
    let group_id_hex = hex::encode(&group_id);
    let sender_did = "did:plc:canarysender";
    let kv_key = b"canary-psk-id";

    // Write unique 64-byte high-entropy canaries into all 5 tables.
    db.write_tx(|tx| {
        tx.insert_message(&MessageRow {
            message_id: "msg-canary-1".into(),
            conversation_id: convo_id.into(),
            group_id: group_id.clone(),
            epoch: 1,
            seq: 1,
            sender_did: sender_did.into(),
            sender_device_id: "dev-1".into(),
            plaintext_json: serde_json::json!({
                "text": c_messages.b64_std,
                "hex": c_messages.hex_lower,
            })
            .to_string(),
            created_at_ms: 1_700_000_000_000,
            is_own: true,
        })?;
        RusqliteKvBackend(tx.conn())
            .kv_put(1, SCOPE_PSK, kv_key, &c_openmls_kv.raw)
            .map_err(catbird_mls::MLSError::from)?;
        tx.put_epoch_secret(&group_id_hex, 7, &c_epoch_secrets.raw, 1_700_000_000_000)?;
        tx.put_pending_op(
            "canary_op",
            "op-1",
            &serde_json::json!({ "secret": c_pending_ops.b64_std }).to_string(),
            1_700_000_000_000,
        )?;
        tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
            item_id: "item-canary-1".into(),
            conversation_id: convo_id.into(),
            group_id_hex: group_id_hex.clone(),
            seq: 1,
            payload_bytes: c_labyrinth_queue.raw.to_vec(),
            created_at_ms: 1_700_000_000_000,
        })?;
        Ok(())
    })
    .expect("write all 5 canaries");

    // Checkpoint WAL via SQLCipher connection before positive-control export.
    {
        let key_spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(&db_key));
        let ckpt_conn = Connection::open(&db_path).expect("open ckpt conn");
        ckpt_conn
            .execute_batch(&format!(
                "PRAGMA key = \"{}\";\n\
                 PRAGMA cipher_plaintext_header_size = 32;\n\
                 PRAGMA wal_checkpoint(TRUNCATE);",
                key_spec.as_str()
            ))
            .expect("pre-delete checkpoint");
    }

    // Positive control: decrypted export BEFORE delete MUST contain all 5 canaries,
    // while raw encrypted files on disk MUST contain 0 occurrences.
    export_sqlcipher_plaintext(&db_path, &db_key, &pre_plain);
    let pre_plain_bytes = std::fs::read(&pre_plain).expect("read pre_plain");
    for c in &all_canaries {
        assert!(
            c.count_in_bytes(&pre_plain_bytes) >= 1,
            "positive control failed: canary `{}` not visible in pre-delete sqlcipher_export",
            c.label
        );
    }
    for disk_file in [&db_path, &wal_path, &shm_path] {
        if disk_file.exists() {
            let raw = std::fs::read(disk_file).expect("read disk file");
            for c in &all_canaries {
                assert_eq!(
                    c.count_in_bytes(&raw),
                    0,
                    "SQLCipher encrypted file `{}` leaked canary `{}` before delete",
                    disk_file.display(),
                    c.label
                );
            }
        }
    }

    // Delete all 5 canaries through real production deletion methods.
    db.write_tx(|tx| {
        let deleted_msgs = tx.purge_messages_from_sender(Some(convo_id), sender_did)?;
        assert_eq!(deleted_msgs, 1);
        RusqliteKvBackend(tx.conn())
            .kv_delete(1, SCOPE_PSK, kv_key)
            .map_err(catbird_mls::MLSError::from)?;
        assert!(tx.delete_epoch_secret(&group_id_hex, 7)?);
        let deleted_ops = tx.delete_pending_op("canary_op", "op-1")?;
        assert_eq!(deleted_ops, 1);
        tx.dequeue_labyrinth_item("item-canary-1")?;
        Ok(())
    })
    .expect("delete all 5 canaries");

    // Close MlsAccountDb handle cleanly, then run PRAGMA wal_checkpoint(TRUNCATE).
    let bg = db.prepare_for_background().expect("prepare_for_background");
    assert!(bg.handle_closed);
    drop(db);

    {
        let key_spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(&db_key));
        let ckpt_conn = Connection::open(&db_path).expect("open post-delete ckpt conn");
        ckpt_conn
            .execute_batch(&format!(
                "PRAGMA key = \"{}\";\n\
                 PRAGMA cipher_plaintext_header_size = 32;",
                key_spec.as_str()
            ))
            .expect("unlock for checkpoint");
        let (busy, _, _): (i64, i64, i64) = ckpt_conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .expect("wal_checkpoint(TRUNCATE)");
        assert_eq!(busy, 0, "wal_checkpoint(TRUNCATE) must not be busy");
    }

    if wal_path.exists() {
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            0,
            "-wal must be truncated to 0 bytes"
        );
    }

    // (a) Scan raw on-disk .db, -wal, -shm bytes: 0 leaks across all encodings.
    let mut disk_leaks = 0usize;
    for disk_file in [&db_path, &wal_path, &shm_path] {
        if disk_file.exists() {
            let bytes = std::fs::read(disk_file).expect("read post-delete disk file");
            for c in &all_canaries {
                let hits = c.count_in_bytes(&bytes);
                disk_leaks += hits;
                assert_eq!(
                    hits,
                    0,
                    "post-delete on-disk `{}` leaked canary `{}`",
                    disk_file.display(),
                    c.label
                );
            }
        }
    }

    // (b) Export decrypted SQLCipher database pages via sqlcipher_export and scan every byte.
    export_sqlcipher_plaintext(&db_path, &db_key, &post_plain);
    let post_plain_bytes = std::fs::read(&post_plain).expect("read post_plain");
    let mut export_leaks = 0usize;
    for c in &all_canaries {
        let hits = c.count_in_bytes(&post_plain_bytes);
        export_leaks += hits;
        assert_eq!(
            hits, 0,
            "post-delete sqlcipher_export plaintext DB leaked canary `{}`",
            c.label
        );
    }

    // (c) Direct SQLite B-tree freed-page proof using SQLCipher's bundled engine:
    // verify that with PRAGMA secure_delete = ON (and NO VACUUM), deleting a row
    // immediately zeroes the freed B-tree page bytes on disk.
    let btree_path = dir.path().join("secure_delete_btree_proof.db");
    let c_btree = Canary::random("btree_freed_page");
    {
        let conn = Connection::open(&btree_path).expect("open btree proof db");
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;\n\
             PRAGMA secure_delete = ON;\n\
             CREATE TABLE secrets (id INTEGER PRIMARY KEY, val BLOB NOT NULL);",
        )
        .unwrap();
        let sd: i64 = conn
            .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sd, 1);
        conn.execute(
            "INSERT INTO secrets (id, val) VALUES (1, ?1)",
            [&c_btree.raw[..]],
        )
        .unwrap();
    }
    let pre_btree_disk = std::fs::read(&btree_path).unwrap();
    assert!(
        c_btree.count_in_bytes(&pre_btree_disk) >= 1,
        "btree positive control must find canary before delete"
    );
    {
        let conn = Connection::open(&btree_path).expect("reopen btree proof db");
        conn.execute_batch("PRAGMA secure_delete = ON;").unwrap();
        conn.execute("DELETE FROM secrets WHERE id = 1", [])
            .unwrap();
    }
    let post_btree_disk = std::fs::read(&btree_path).unwrap();
    assert_eq!(
        c_btree.count_in_bytes(&post_btree_disk),
        0,
        "PRAGMA secure_delete = ON must zero freed B-tree page slots without VACUUM"
    );

    println!(
        "[canary][sqlcipher] tables=5 raw_disk_leaks={} exported_page_leaks={} btree_secure_delete_leaks=0 wal_truncated=true",
        disk_leaks, export_leaks
    );
}

// ---------------------------------------------------------------------------
// Logging / tracing / Debug / Display / FFI Error Canary Tests
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FieldRecorder(String);

impl Visit for FieldRecorder {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(&mut self.0, " {}={:?}", field.name(), value);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        use std::fmt::Write as _;
        let _ = write!(&mut self.0, " {}={}", field.name(), value);
    }
}

struct TracingCapture {
    lines: Arc<Mutex<Vec<String>>>,
}

impl tracing::Subscriber for TracingCapture {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}
    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut rec = FieldRecorder::default();
        event.record(&mut rec);
        let line = format!(
            "[{}][{}]{}",
            event.metadata().level(),
            event.metadata().target(),
            rec.0
        );
        self.lines.lock().unwrap().push(line);
    }
    fn enter(&self, _span: &span::Id) {}
    fn exit(&self, _span: &span::Id) {}
}

fn assert_text_has_no_canary(context: &str, text: &str, canaries: &[(&str, &[u8])]) {
    for (name, raw) in canaries {
        let raw_s = String::from_utf8_lossy(raw);
        if raw.len() >= 8 && raw_s.is_ascii() {
            assert!(
                !text.contains(raw_s.as_ref()),
                "{context}: leaked raw `{name}` in `{text}`"
            );
        }
        let hex_l = hex::encode(raw);
        let hex_u = hex_l.to_uppercase();
        let b64_s = STANDARD.encode(raw);
        let b64_u = URL_SAFE_NO_PAD.encode(raw);
        for (enc, needle) in [
            ("hex_lower", hex_l.as_str()),
            ("hex_upper", hex_u.as_str()),
            ("b64_std", b64_s.as_str()),
            ("b64_url", b64_u.as_str()),
        ] {
            assert!(
                !text.contains(needle),
                "{context}: leaked {enc} `{name}` in `{text}`"
            );
        }
    }
}

#[test]
fn logging_debug_display_tracing_and_ffi_errors_never_leak_canaries() {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = TracingCapture {
        lines: Arc::clone(&logs),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    let mut key_32 = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key_32);
    let mut db_key_32 = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut db_key_32);
    let dpop_canary =
        b"eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0In0.CANARY_DPOP_TOKEN_SECRET_987654321";
    let plaintext_canary = b"CANARY_SECRET_MESSAGE_PLAINTEXT_ABCD1234EFGH5678";
    let recovery_canary = b"20CANARYRECOVERYCODEAAAAAAAAAAAAAAAAAAAA";
    let media_iv_canary = [0xABu8; 24];

    let canaries: Vec<(&str, &[u8])> = vec![
        ("circle_key", &key_32),
        ("db_key", &db_key_32),
        ("dpop_token", dpop_canary),
        ("plaintext", plaintext_canary),
        ("recovery_code", recovery_canary),
        ("media_iv", &media_iv_canary),
    ];

    // 1. Redacted Debug on key/plaintext carriers
    let opened = OpenedCircleKey {
        key: key_32,
        circle_id: "3kcircle".into(),
        key_version: 1,
    };
    let open_res = CircleKeyOpenResult {
        circle_key: key_32.to_vec(),
        circle_id: "3kcircle".into(),
        key_version: 1,
    };
    let seal_req = CirclePostSealRequest {
        circle_id: "3kcircle".into(),
        key_version: 1,
        circle_key: key_32.to_vec(),
        post_uri: "at://did:plc:alice/blue.catbird.circle.post/3kpost".into(),
        author_did: "did:plc:alice".into(),
        created_at: "2026-12-13T00:00:00Z".into(),
        payload_json: String::from_utf8_lossy(plaintext_canary).into_owned(),
        reply_json: Some(String::from_utf8_lossy(dpop_canary).into_owned()),
        attachments_json: vec![],
    };
    let open_req = CirclePostOpenRequest {
        record_json: "{}".into(),
        post_uri: "at://did:plc:alice/blue.catbird.circle.post/3kpost".into(),
        author_did: "did:plc:alice".into(),
        circle_key: key_32.to_vec(),
        author_epoch_json: "{}".into(),
    };
    let media_key = CircleMediaKey {
        cid: "bafkrei".into(),
        key: key_32.to_vec(),
        iv: media_iv_canary.to_vec(),
        sha256: "00".repeat(32),
        mime_type: "image/png".into(),
        alt: None,
        width: None,
        height: None,
    };
    let post_payload = CirclePostPayload {
        post: serde_json::json!({ "text": String::from_utf8_lossy(plaintext_canary) }),
        media: vec![media_key.clone()],
        created_at: "2026-12-13T00:00:00Z".into(),
    };
    let invite_rec = AdminInviteLinkSecretRecord::new(
        "11111111-1111-4111-8111-111111111111".into(),
        "22222222-2222-4222-8222-222222222222".into(),
        "did:web:sequencer.catbird.blue".into(),
        &key_32,
        "2026-12-13T00:00:00Z".into(),
    )
    .unwrap();

    for (label, dbg) in [
        ("OpenedCircleKey", format!("{opened:?}")),
        ("CircleKeyOpenResult", format!("{open_res:?}")),
        ("CirclePostSealRequest", format!("{seal_req:?}")),
        ("CirclePostOpenRequest", format!("{open_req:?}")),
        ("CircleMediaKey", format!("{media_key:?}")),
        ("CirclePostPayload", format!("{post_payload:?}")),
        ("AdminInviteLinkSecretRecord", format!("{invite_rec:?}")),
    ] {
        tracing::info!(?label, value = %dbg, "canary debug audit");
        assert_text_has_no_canary(label, &dbg, &canaries);
    }

    // 2. Failing Circle seal/open & FFI error paths
    let author_keys = MailboxKeys::derive(&[0x55u8; 32], 0);
    let header = CirclePostHeader {
        circle_id: "3kcircle".into(),
        key_version: 1,
        post_uri: "at://did:plc:alice/blue.catbird.circle.post/3kpost".into(),
        author_did: "did:plc:alice".into(),
        created_at: "2026-12-13T00:00:00Z".into(),
    };
    let sealed = seal_post(&post_payload, &header, &key_32, &author_keys, [0x77; 32]).unwrap();
    let wrong_circle_key = [0x99u8; 32];
    let open_err =
        open_post(&sealed, &header, &wrong_circle_key, &author_keys.sig_public).unwrap_err();
    let ffi_err: CircleFfiError = open_err.clone().into();
    let err_dump = format!("{open_err} | {open_err:?} | {ffi_err} | {ffi_err:?}");
    tracing::warn!(%ffi_err, "circle open failed");
    assert_text_has_no_canary("open_post/CircleFfiError", &err_dump, &canaries);

    // 3. Failing Circle post JSON / AEAD malformed payload error never quotes plaintext
    let post_key = derive_post_key(&key_32, &header.circle_id, &header.post_uri);
    let malformed_pt = format!(
        "{{\"text\":\"{}\", broken",
        String::from_utf8_lossy(plaintext_canary)
    );
    let padded = labyrinth::padding::pad(malformed_pt.as_bytes());
    let ct = labyrinth::aead::encrypt(
        labyrinth::aead::Suite::DndkGcm,
        &post_key,
        &catbird_mls::circles::post::post_aad(&header),
        &padded,
    )
    .unwrap();
    let mut sig_msg = b"catbird.circle.post.sig.v1:".to_vec();
    sig_msg.extend_from_slice(&ct);
    let bad_sealed = catbird_mls::circles::post::SealedPost {
        ciphertext: ct,
        sig: author_keys.sig_secret.sign(&sig_msg).unwrap(),
        author_epoch_head: [0x77; 32],
    };
    let malformed_err =
        open_post(&bad_sealed, &header, &key_32, &author_keys.sig_public).unwrap_err();
    assert_eq!(
        malformed_err,
        CircleError::Malformed(catbird_mls::circles::post::PAYLOAD_MALFORMED.into())
    );
    let malformed_dump = format!("{malformed_err} | {malformed_err:?}");
    assert_text_has_no_canary("open_post malformed payload", &malformed_dump, &canaries);

    // 4. Failing SQLCipher wrong-key open_native must never echo db_key or 96-hex key spec
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("wrong_key_test.db");
    {
        let db = MlsAccountDb::open_native(&db_path, &db_key_32, OpenMode::App).unwrap();
        let _ = db.prepare_for_background().unwrap();
    }
    let mut wrong_db_key = db_key_32;
    wrong_db_key[0] ^= 0xFF;
    let sql_err = match MlsAccountDb::open_native(&db_path, &wrong_db_key, OpenMode::App) {
        Ok(_) => panic!("wrong key must fail"),
        Err(e) => e,
    };
    let sql_dump = format!("{sql_err} | {sql_err:?}");
    tracing::error!(%sql_err, "sqlcipher open failed");
    assert_text_has_no_canary("MlsAccountDb wrong key", &sql_dump, &canaries);
    let key_spec_str = derive_sqlcipher_96hex_key_spec(&wrong_db_key);
    assert!(
        !sql_dump.contains(&key_spec_str),
        "SQLCipher error leaked 96-hex key spec"
    );

    // 5. Failing archive_commitment verification
    let bad_env = PrivateMessageAadEnvelope {
        version: 1,
        archive_commitment: [0x01; 32],
    };
    let ac_err = bad_env
        .verify_payload(&key_32, plaintext_canary)
        .unwrap_err();
    let ac_dump = format!("{ac_err} | {ac_err:?}");
    tracing::warn!(%ac_err, "archive commitment verify failed");
    assert_text_has_no_canary("archive_commitment err", &ac_dump, &canaries);

    // 6. Verify all captured tracing lines contain ZERO canary leaks
    let captured = logs.lock().unwrap();
    assert!(
        !captured.is_empty(),
        "tracing subscriber must capture events"
    );
    for (idx, line) in captured.iter().enumerate() {
        assert_text_has_no_canary(&format!("tracing line #{idx}"), line, &canaries);
    }

    println!(
        "[canary][logging] checked_canaries={} tracing_events={} leaks=0",
        canaries.len(),
        captured.len()
    );
}
