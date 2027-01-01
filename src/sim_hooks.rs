//! Pure-Rust deterministic clock, entropy, OpenMLS crypto/rand provider,
//! `I6` autocommit transaction probe, and `buggify!` fault-injection seams
//! for the Catbird MLS Hydrostatic Pressure Tank (`catbird-sim`).

#[cfg(all(feature = "sim", not(target_arch = "wasm32")))]
pub use crate::repo_proof::{build_repo_proof_car_v1, encode_atproto_json_record_dagcbor};

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime as OpenMlsSystemTime, UNIX_EPOCH as OPENMLS_UNIX_EPOCH};
#[cfg(target_arch = "wasm32")]
use web_time::{SystemTime as OpenMlsSystemTime, UNIX_EPOCH as OPENMLS_UNIX_EPOCH};

use chrono::{SecondsFormat, TimeZone, Utc};
use hpke_rs_crypto::{
    types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm},
    TryCryptoRng, TryRng,
};
use hpke_rs_libcrux::HpkeLibcrux;
use openmls::prelude::{
    KeyPackage, KeyPackageIn, KeyPackageVerifyError, MlsGroupJoinConfig, ProtocolVersion,
    PublicTreeError, RatchetTreeIn, StagedWelcome, Welcome, WelcomeError,
};
use openmls::treesync::errors::LeafNodeValidationError;
use openmls::treesync::LeafNodeSource;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider as LibcruxCryptoProvider;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::storage::{StorageProvider, CURRENT_VERSION};
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeAeadType, HpkeCiphertext,
    HpkeConfig, HpkeKdfType, HpkeKemType, HpkeKeyPair, KemOutput, SignatureScheme,
};
use openmls_traits::OpenMlsProvider;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use tls_codec::SecretVLBytes;
use zeroize::Zeroize;

use crate::error::MLSError;

/// Initial canonical `buggify!` fault-injection site identifiers.
pub const INITIAL_BUGGIFY_SITES: &[&str] = &[
    "after_http_2xx_before_db_commit",
    "between_labyrinth_enqueue_and_flush",
    "before_wal_passive_checkpoint",
];

// ---------------------------------------------------------------------------
// SimClock
// ---------------------------------------------------------------------------

/// Format Unix epoch milliseconds as canonical `YYYY-MM-DDTHH:MM:SS.sssZ`.
pub fn format_ms_rfc3339_millis(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(|| Utc.timestamp_millis_opt(0).single().expect("epoch 0 valid"))
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Deterministic or wall-clock time source for [`crate::client::CatbirdMlsClient`].
pub trait SimClock: Send + Sync {
    /// Opt in only if scheduling read callbacks on different threads cannot
    /// change the sequence observed by a deterministic replay.
    fn permits_parallel_reads(&self) -> bool {
        false
    }

    /// Current Unix timestamp in milliseconds.
    fn now_ms(&self) -> i64;

    /// Current Unix timestamp in whole seconds.
    fn now_secs(&self) -> u64 {
        (self.now_ms().max(0) as u64) / 1_000
    }

    /// Current UTC timestamp formatted as millisecond-precision RFC 3339 (`...Z`).
    fn now_rfc3339_millis(&self) -> String {
        format_ms_rfc3339_millis(self.now_ms())
    }
}

/// Production wall-clock implementation backed by [`chrono::Utc::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SimClock for SystemClock {
    fn permits_parallel_reads(&self) -> bool {
        true
    }

    fn now_ms(&self) -> i64 {
        Utc::now().timestamp_millis()
    }
}

/// Deterministic monotonically advancing clock for simulation tests.
#[derive(Debug)]
pub struct FixedStepClock {
    next_ms: AtomicI64,
    step_ms: i64,
}

impl FixedStepClock {
    pub fn new(start_ms: i64, step_ms: i64) -> Self {
        Self {
            next_ms: AtomicI64::new(start_ms),
            step_ms,
        }
    }

    /// Inspect the next timestamp without advancing the counter.
    pub fn peek_ms(&self) -> i64 {
        self.next_ms.load(Ordering::SeqCst)
    }

    /// Advance the clock by `delta_ms` and return the new timestamp.
    pub fn advance_ms(&self, delta_ms: i64) -> i64 {
        self.next_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}

impl SimClock for FixedStepClock {
    fn permits_parallel_reads(&self) -> bool {
        // A frozen clock never advances on read. Advancing clocks must
        // observe reads in the same order on every seeded replay.
        self.step_ms == 0
    }

    fn now_ms(&self) -> i64 {
        self.next_ms.fetch_add(self.step_ms, Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------
// SimEntropy
// ---------------------------------------------------------------------------

/// Deterministic or OS CSPRNG byte source for [`crate::client::CatbirdMlsClient`].
pub trait SimEntropy: Send + Sync {
    /// Opt in only if scheduling read callbacks on different threads cannot
    /// change the sequence observed by a deterministic replay.
    fn permits_parallel_reads(&self) -> bool {
        false
    }

    fn fill_bytes(&self, dest: &mut [u8]);
}

/// Production OS CSPRNG entropy source (`rand::rngs::OsRng`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsSimEntropy;

impl SimEntropy for OsSimEntropy {
    fn permits_parallel_reads(&self) -> bool {
        true
    }

    fn fill_bytes(&self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("OS CSPRNG");
    }
}

/// Seeded `ChaCha20` deterministic CSPRNG with domain-separated `(seed, label)` derivation.
pub struct ChaChaSimEntropy {
    rng: Mutex<ChaCha20Rng>,
}

impl fmt::Debug for ChaChaSimEntropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaChaSimEntropy").finish_non_exhaustive()
    }
}

impl ChaChaSimEntropy {
    pub fn from_seed(seed: u64, label: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"catbird-sim-entropy-v1\0");
        hasher.update(seed.to_le_bytes());
        hasher.update((label.len() as u64).to_le_bytes());
        hasher.update(label);
        let seed_bytes: [u8; 32] = hasher.finalize().into();
        Self {
            rng: Mutex::new(ChaCha20Rng::from_seed(seed_bytes)),
        }
    }
}

impl SimEntropy for ChaChaSimEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        self.rng
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fill_bytes(dest);
    }
}

/// Draw a fixed-size random byte array from a [`SimEntropy`] source.
pub fn sim_random_array<const N: usize>(entropy: &dyn SimEntropy) -> [u8; N] {
    let mut out = [0u8; N];
    entropy.fill_bytes(&mut out);
    out
}

/// Draw a deterministic RFC 4122 UUIDv4 from a [`SimEntropy`] source.
pub fn sim_uuid_v4(entropy: &dyn SimEntropy) -> uuid::Uuid {
    let mut bytes = sim_random_array::<16>(entropy);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes)
}

/// Draw an RFC 4122 UUIDv4 from an [`OpenMlsRand`] provider.
pub fn openmls_rand_uuid_v4<R: OpenMlsRand>(rand: &R) -> Result<uuid::Uuid, MLSError> {
    let mut bytes: [u8; 16] = rand
        .random_array()
        .map_err(|e| MLSError::Cryptography(format!("OpenMlsRand uuid_v4 failed: {e:?}")))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(uuid::Uuid::from_bytes(bytes))
}

/// Deterministically generate an OpenMLS `SignatureKeyPair` from [`SimEntropy`].
pub fn sim_signature_keypair(
    entropy: &dyn SimEntropy,
    scheme: SignatureScheme,
) -> Result<SignatureKeyPair, MLSError> {
    match scheme {
        SignatureScheme::ED25519 => {
            for _ in 0..100 {
                let mut sk = [0u8; 32];
                entropy.fill_bytes(&mut sk);
                if sk.iter().any(|&b| b != 0) {
                    let signing = ed25519_dalek::SigningKey::from_bytes(&sk);
                    let pk = signing.verifying_key().to_bytes().to_vec();
                    let sk_vec = sk.to_vec();
                    sk.zeroize();
                    return Ok(SignatureKeyPair::from_raw(scheme, sk_vec, pk));
                }
            }
            Err(MLSError::Cryptography(
                "SimEntropy produced 100 consecutive all-zero Ed25519 keys".to_string(),
            ))
        }
        other => Err(MLSError::Cryptography(format!(
            "unsupported signature scheme for deterministic keygen: {other:?}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// SimClientHooks & TxAutocommitProbe (`I6`)
// ---------------------------------------------------------------------------

/// Clock, entropy, and deterministic automatic-PCS policy injected into
/// [`crate::client::CatbirdMlsClient::open_with_hooks`].
#[derive(Clone)]
pub struct SimClientHooks {
    pub clock: Arc<dyn SimClock>,
    pub entropy: Arc<dyn SimEntropy>,
    /// Maximum time in one MLS epoch before an automatic sender self-update (`group`).
    pub pcs_max_age_ms: i64,
    /// Maximum durable application messages in one MLS epoch before an automatic self-update (`group`).
    pub pcs_max_messages: u64,
    /// Relaxed active-sender PCS age threshold on `channel` (default 14 days, `Spec §6.3 #5`).
    pub channel_pcs_max_age_ms: i64,
    /// Relaxed active-sender PCS sent-message count threshold on `channel` (default 500, `Spec §6.3 #5`).
    pub channel_pcs_max_sent_messages: u64,
    /// Per-channel cooldown (ms) between blank-subtree healing self-updates (default 10 min, `Spec §6.3 #4`).
    pub channel_tree_heal_rate_limit_ms: i64,
}

impl fmt::Debug for SimClientHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimClientHooks").finish_non_exhaustive()
    }
}

impl Default for SimClientHooks {
    fn default() -> Self {
        Self::system_default()
    }
}

impl SimClientHooks {
    /// Default-feature clients can also inject a replay clock or seeded entropy.
    /// Thread-bound fixture callbacks always stay on the caller.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn permits_parallel_reads(&self) -> bool {
        !cfg!(any(feature = "sim", feature = "fixture-public-reads"))
            && self.clock.permits_parallel_reads()
            && self.entropy.permits_parallel_reads()
    }

    pub const DEFAULT_PCS_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1_000;
    pub const DEFAULT_PCS_MAX_MESSAGES: u64 = 100;
    pub const DEFAULT_CHANNEL_PCS_MAX_AGE_MS: i64 =
        crate::client::channel_scaling::CHANNEL_PCS_MAX_ACTIVE_AGE_MS;
    pub const DEFAULT_CHANNEL_PCS_MAX_SENT_MESSAGES: u64 =
        crate::client::channel_scaling::CHANNEL_PCS_MAX_SENT_MESSAGES;
    pub const DEFAULT_CHANNEL_TREE_HEAL_RATE_LIMIT_MS: i64 =
        crate::client::channel_scaling::TREE_HEALING_DEFAULT_RATE_LIMIT_MS;

    pub fn system_default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsSimEntropy),
            pcs_max_age_ms: Self::DEFAULT_PCS_MAX_AGE_MS,
            pcs_max_messages: Self::DEFAULT_PCS_MAX_MESSAGES,
            channel_pcs_max_age_ms: Self::DEFAULT_CHANNEL_PCS_MAX_AGE_MS,
            channel_pcs_max_sent_messages: Self::DEFAULT_CHANNEL_PCS_MAX_SENT_MESSAGES,
            channel_tree_heal_rate_limit_ms: Self::DEFAULT_CHANNEL_TREE_HEAL_RATE_LIMIT_MS,
        }
    }

    pub fn new(clock: Arc<dyn SimClock>, entropy: Arc<dyn SimEntropy>) -> Self {
        Self {
            clock,
            entropy,
            pcs_max_age_ms: Self::DEFAULT_PCS_MAX_AGE_MS,
            pcs_max_messages: Self::DEFAULT_PCS_MAX_MESSAGES,
            channel_pcs_max_age_ms: Self::DEFAULT_CHANNEL_PCS_MAX_AGE_MS,
            channel_pcs_max_sent_messages: Self::DEFAULT_CHANNEL_PCS_MAX_SENT_MESSAGES,
            channel_tree_heal_rate_limit_ms: Self::DEFAULT_CHANNEL_TREE_HEAL_RATE_LIMIT_MS,
        }
    }

    /// Override automatic-PCS thresholds. Zero disables that threshold.
    pub fn with_pcs_policy(mut self, max_age_ms: i64, max_messages: u64) -> Self {
        self.pcs_max_age_ms = max_age_ms.max(0);
        self.pcs_max_messages = max_messages;
        self
    }

    /// Override `channel` relaxed active-sender PCS and blank-subtree healing cooldown thresholds.
    pub fn with_channel_scaling_policy(
        mut self,
        channel_pcs_max_age_ms: i64,
        channel_pcs_max_sent_messages: u64,
        channel_tree_heal_rate_limit_ms: i64,
    ) -> Self {
        self.channel_pcs_max_age_ms = channel_pcs_max_age_ms.max(0);
        self.channel_pcs_max_sent_messages = channel_pcs_max_sent_messages;
        self.channel_tree_heal_rate_limit_ms = channel_tree_heal_rate_limit_ms.max(0);
        self
    }

    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    pub fn now_secs(&self) -> u64 {
        self.clock.now_secs()
    }

    pub fn now_rfc3339_millis(&self) -> String {
        self.clock.now_rfc3339_millis()
    }

    pub fn fill_bytes(&self, dest: &mut [u8]) {
        self.entropy.fill_bytes(dest);
    }

    pub fn random_array<const N: usize>(&self) -> [u8; N] {
        sim_random_array(self.entropy.as_ref())
    }

    pub fn uuid_v4(&self) -> uuid::Uuid {
        sim_uuid_v4(self.entropy.as_ref())
    }

    pub fn signature_keypair(&self, scheme: SignatureScheme) -> Result<SignatureKeyPair, MLSError> {
        sim_signature_keypair(self.entropy.as_ref(), scheme)
    }

    pub fn openmls_provider<S>(&self, storage: S) -> SeededOpenMlsCryptoProvider<S> {
        SeededOpenMlsCryptoProvider::with_storage(Arc::clone(&self.entropy), storage)
    }

    /// Execute `f` with Labyrinth's CSPRNG routed strictly through `self.entropy`.
    #[cfg(feature = "labyrinth")]
    pub fn with_labyrinth_rng<T>(&self, f: impl FnOnce() -> T) -> T {
        let entropy = Arc::clone(&self.entropy);
        let hook: labyrinth::encoding::RandomFillHook = Arc::new(move |out: &mut [u8]| {
            entropy.fill_bytes(out);
            Ok(())
        });
        labyrinth::encoding::with_random_hook(hook, f)
    }

    /// No-op passthrough when the `labyrinth` feature is disabled.
    #[cfg(not(feature = "labyrinth"))]
    pub fn with_labyrinth_rng<T>(&self, f: impl FnOnce() -> T) -> T {
        f()
    }

    /// Validate `kp_in` cryptographically and check its lifetime against `self.now_secs()`.
    pub fn validate_key_package(
        &self,
        kp_in: KeyPackageIn,
        crypto: &impl OpenMlsCrypto,
        version: ProtocolVersion,
    ) -> Result<KeyPackage, KeyPackageVerifyError> {
        validate_key_package_at(kp_in, crypto, version, self.now_secs())
    }

    /// Stage an MLS `Welcome` and validate the joiner's own `KeyPackage` leaf lifetime against
    /// `self.now_secs()`.
    pub fn build_staged_welcome<P: openmls::storage::OpenMlsProvider>(
        &self,
        provider: &P,
        join_config: &MlsGroupJoinConfig,
        welcome: Welcome,
        ratchet_tree: Option<RatchetTreeIn>,
    ) -> Result<StagedWelcome, WelcomeError<P::StorageError>> {
        build_staged_welcome_at(
            provider,
            join_config,
            welcome,
            ratchet_tree,
            self.now_secs(),
        )
    }
}

/// Convert Unix timestamp seconds from [`SimClock`] into OpenMLS's platform `SystemTime`.
pub fn sim_unix_system_time(now_secs: u64) -> OpenMlsSystemTime {
    OPENMLS_UNIX_EPOCH
        .checked_add(Duration::from_secs(now_secs))
        .unwrap_or(OPENMLS_UNIX_EPOCH)
}

/// Cryptographically validate `kp_in` (signatures, protocol version, capabilities, distinct keys)
/// while enforcing `[not_before, not_after)` strictly against `now_secs` instead of real wall-clock.
pub fn validate_key_package_at(
    kp_in: KeyPackageIn,
    crypto: &impl OpenMlsCrypto,
    version: ProtocolVersion,
    now_secs: u64,
) -> Result<KeyPackage, KeyPackageVerifyError> {
    kp_in.validate_with_lifetime_policy(
        crypto,
        version,
        openmls::prelude::LeafNodeLifetimePolicy::VerifyAt(now_secs),
    )
}

/// Stage an MLS `Welcome` via `JoinBuilder::skip_lifetime_validation()` (preserving full GroupInfo
/// signature, tree hash, parent hash, and leaf signature verification) and validate the joiner's
/// own `LeafNodeSource::KeyPackage(lifetime)` leaf against `now_secs`.
///
/// The other members' leaves are not held to `now_secs`. A leaf keeps its key package's lifetime
/// until that device itself commits, so a member that has only sent and received messages for
/// longer than a key package lives would otherwise keep every new device out of the group. RFC
/// 9420 Section 7.3 makes this check optional for "a ratchet tree of the group the client is
/// joining"; each such key package was checked when its Add was created and sequenced.
pub fn build_staged_welcome_at<P: openmls::storage::OpenMlsProvider>(
    provider: &P,
    join_config: &MlsGroupJoinConfig,
    welcome: Welcome,
    ratchet_tree: Option<RatchetTreeIn>,
    now_secs: u64,
) -> Result<StagedWelcome, WelcomeError<P::StorageError>> {
    build_staged_welcome_with_extension_at(
        provider,
        join_config,
        welcome,
        ratchet_tree,
        now_secs,
        None,
    )
    .map(|(staged, _)| staged)
}

/// Inspect an incoming `Welcome` inside a read-only overlay to extract its unverified
/// `GroupContext` coordinates (`epoch`, 32-byte `tree_hash`) and whether it omitted the inline
/// RFC 9420 `RatchetTree` extension `2` (requiring out-of-band `blue.catbird.chat.getRatchetTree`
/// fetch before staging, `Spec §6.2 #1`).
///
/// MUST ONLY be called against a throwaway copy-on-write overlay (`KvWriteOverlay`) because
/// `StagedWelcome::build_from_welcome` deletes the matched one-time KeyPackage from storage.
pub fn peek_welcome_oob_ratchet_tree_info<P: openmls::storage::OpenMlsProvider>(
    provider: &P,
    join_config: &MlsGroupJoinConfig,
    welcome: Welcome,
) -> Result<WelcomeOobRatchetTreeInfo, WelcomeError<P::StorageError>> {
    let builder = StagedWelcome::build_from_welcome(provider, join_config, welcome)?;
    let gi = builder.processed_welcome().unverified_group_info();
    let has_inline_ratchet_tree = gi.extensions().ratchet_tree().is_some();
    let epoch = gi.group_context().epoch().as_u64();
    let tree_hash = gi.group_context().tree_hash().to_vec();
    Ok(WelcomeOobRatchetTreeInfo {
        has_inline_ratchet_tree,
        epoch,
        tree_hash,
    })
}

/// Metadata extracted from a Welcome's decrypted `GroupInfo` before full ratchet-tree staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WelcomeOobRatchetTreeInfo {
    pub has_inline_ratchet_tree: bool,
    pub epoch: u64,
    pub tree_hash: Vec<u8>,
}

/// [`build_staged_welcome_at`] that also returns the bytes of the GroupInfo extension of the
/// private-use type `extension_type`, if the GroupInfo carries one. Staging verifies the GroupInfo
/// signature that covers them under the Welcome sender's leaf (`StagedWelcome::welcome_sender`):
/// once this returns `Ok`, that sender authenticated them.
pub fn build_staged_welcome_with_extension_at<P: openmls::storage::OpenMlsProvider>(
    provider: &P,
    join_config: &MlsGroupJoinConfig,
    welcome: Welcome,
    ratchet_tree: Option<RatchetTreeIn>,
    now_secs: u64,
    extension_type: Option<u16>,
) -> Result<(StagedWelcome, Option<Vec<u8>>), WelcomeError<P::StorageError>> {
    let (staged, first, _) = build_staged_welcome_with_extensions_at(
        provider,
        join_config,
        welcome,
        ratchet_tree,
        now_secs,
        extension_type,
        None,
    )?;
    Ok((staged, first))
}

/// [`build_staged_welcome_at`] returning up to two private-use GroupInfo extensions (e.g.
/// `0xFF01` attestation + `0xFF03` `history_keyring_transfer`), both covered by the verified
/// Welcome GroupInfo signature.
pub fn build_staged_welcome_with_extensions_at<P: openmls::storage::OpenMlsProvider>(
    provider: &P,
    join_config: &MlsGroupJoinConfig,
    welcome: Welcome,
    ratchet_tree: Option<RatchetTreeIn>,
    now_secs: u64,
    first_extension_type: Option<u16>,
    second_extension_type: Option<u16>,
) -> Result<(StagedWelcome, Option<Vec<u8>>, Option<Vec<u8>>), WelcomeError<P::StorageError>> {
    let sim_time = sim_unix_system_time(now_secs);
    let mut builder = StagedWelcome::build_from_welcome(provider, join_config, welcome)?;
    let first_ext = first_extension_type.and_then(|extension_type| {
        builder
            .processed_welcome()
            .unverified_group_info()
            .extensions()
            .unknown(extension_type)
            .map(|extension| extension.0.clone())
    });
    let second_ext = second_extension_type.and_then(|extension_type| {
        builder
            .processed_welcome()
            .unverified_group_info()
            .extensions()
            .unknown(extension_type)
            .map(|extension| extension.0.clone())
    });
    if let Some(rt) = ratchet_tree {
        builder = builder.with_ratchet_tree(rt);
    }
    let staged = builder.skip_lifetime_validation().build()?;
    let own_leaf = staged.own_leaf_node().ok_or(WelcomeError::PublicTreeError(
        PublicTreeError::MalformedTree,
    ))?;
    if let LeafNodeSource::KeyPackage(lifetime) = own_leaf.leaf_node_source() {
        lifetime
            .validate_with_time(sim_time)
            .map_err(LeafNodeValidationError::Lifetime)?;
    }
    Ok((staged, first_ext, second_ext))
}

/// Shareable probe allowing `SimTransport::execute_http` to assert that no SQLite
/// transaction is active on the calling device (`Spec §5 I6`, Oracle `O1`).
#[derive(Clone)]
pub struct TxAutocommitProbe {
    is_in_tx: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl fmt::Debug for TxAutocommitProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxAutocommitProbe")
            .field("is_in_transaction", &self.is_in_transaction())
            .finish()
    }
}

impl TxAutocommitProbe {
    pub fn new(is_in_tx: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        Self { is_in_tx }
    }

    pub fn is_in_transaction(&self) -> bool {
        (self.is_in_tx)()
    }
}

// ---------------------------------------------------------------------------
// SeededOpenMlsCryptoProvider
// ---------------------------------------------------------------------------

/// Error type for [`SimOpenMlsRand`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimRandError;

impl fmt::Display for SimRandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SimOpenMlsRand error")
    }
}

impl std::error::Error for SimRandError {}

/// [`OpenMlsRand`] adapter backed strictly by [`SimEntropy`].
#[derive(Clone)]
pub struct SimOpenMlsRand {
    entropy: Arc<dyn SimEntropy>,
}

impl fmt::Debug for SimOpenMlsRand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimOpenMlsRand").finish_non_exhaustive()
    }
}

impl SimOpenMlsRand {
    pub fn new(entropy: Arc<dyn SimEntropy>) -> Self {
        Self { entropy }
    }
}

impl OpenMlsRand for SimOpenMlsRand {
    type Error = SimRandError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        let mut out = [0u8; N];
        self.entropy.fill_bytes(&mut out);
        Ok(out)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        let mut out = vec![0u8; len];
        self.entropy.fill_bytes(&mut out);
        Ok(out)
    }
}

struct SimHpkePrng {
    entropy: Arc<dyn SimEntropy>,
}

impl Zeroize for SimHpkePrng {
    fn zeroize(&mut self) {}
}

impl TryCryptoRng for SimHpkePrng {}

impl TryRng for SimHpkePrng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.entropy.fill_bytes(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.entropy.fill_bytes(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.entropy.fill_bytes(dst);
        Ok(())
    }
}

fn shared_stateless_libcrux() -> Result<&'static LibcruxCryptoProvider, CryptoError> {
    static INSTANCE: OnceLock<Option<LibcruxCryptoProvider>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| LibcruxCryptoProvider::new().ok())
        .as_ref()
        .ok_or(CryptoError::InsufficientRandomness)
}

fn map_hpke_config(
    config: HpkeConfig,
    entropy: &Arc<dyn SimEntropy>,
) -> hpke_rs::Hpke<HpkeLibcrux<SimHpkePrng>> {
    let kem = match config.0 {
        HpkeKemType::DhKemP256 => KemAlgorithm::DhKemP256,
        HpkeKemType::DhKemP384 => KemAlgorithm::DhKemP384,
        HpkeKemType::DhKemP521 => KemAlgorithm::DhKemP521,
        HpkeKemType::DhKem25519 => KemAlgorithm::DhKem25519,
        HpkeKemType::DhKem448 => KemAlgorithm::DhKem448,
        HpkeKemType::XWingKemDraft6 => KemAlgorithm::XWingDraft06,
        HpkeKemType::MlKem768 => KemAlgorithm::MlKem768,
        HpkeKemType::MlKem1024 => KemAlgorithm::MlKem1024,
        HpkeKemType::MlKem768P256 => KemAlgorithm::MlKem768P256,
        HpkeKemType::MlKem1024P384 => KemAlgorithm::MlKem1024P384,
    };
    let kdf = match config.1 {
        HpkeKdfType::HkdfSha256 => KdfAlgorithm::HkdfSha256,
        HpkeKdfType::HkdfSha384 => KdfAlgorithm::HkdfSha384,
        HpkeKdfType::HkdfSha512 => KdfAlgorithm::HkdfSha512,
    };
    let aead = match config.2 {
        HpkeAeadType::AesGcm128 => AeadAlgorithm::Aes128Gcm,
        HpkeAeadType::AesGcm256 => AeadAlgorithm::Aes256Gcm,
        HpkeAeadType::ChaCha20Poly1305 => AeadAlgorithm::ChaCha20Poly1305,
        HpkeAeadType::Export => AeadAlgorithm::HpkeExport,
    };
    hpke_rs::Hpke::<HpkeLibcrux<SimHpkePrng>>::new_with_rng(
        hpke_rs::Mode::Base,
        kem,
        kdf,
        aead,
        SimHpkePrng {
            entropy: Arc::clone(entropy),
        },
    )
}

/// Deterministic [`OpenMlsCrypto`] provider delegating pure primitives to `libcrux`
/// while routing every keygen and HPKE encapsulation strictly through [`SimEntropy`].
#[derive(Clone)]
pub struct SeededOpenMlsCrypto {
    entropy: Arc<dyn SimEntropy>,
}

impl fmt::Debug for SeededOpenMlsCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeededOpenMlsCrypto")
            .finish_non_exhaustive()
    }
}

impl SeededOpenMlsCrypto {
    pub fn new(entropy: Arc<dyn SimEntropy>) -> Self {
        Self { entropy }
    }
}

impl OpenMlsCrypto for SeededOpenMlsCrypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        shared_stateless_libcrux()?.supports(ciphersuite)
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        shared_stateless_libcrux()
            .map(|c| c.supported_ciphersuites())
            .unwrap_or_default()
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        shared_stateless_libcrux()?.hkdf_extract(hash_type, salt, ikm)
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        shared_stateless_libcrux()?.hmac(hash_type, key, message)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        shared_stateless_libcrux()?.hkdf_expand(hash_type, prk, info, okm_len)
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        shared_stateless_libcrux()?.hash(hash_type, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        shared_stateless_libcrux()?.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        shared_stateless_libcrux()?.aead_decrypt(alg, key, ct_tag, nonce, aad)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        if !matches!(alg, SignatureScheme::ED25519) {
            return Err(CryptoError::UnsupportedSignatureScheme);
        }
        let mut sk = [0u8; 32];
        for _ in 0..100 {
            self.entropy.fill_bytes(&mut sk);
            if sk.iter().any(|&b| b != 0) {
                let signing = ed25519_dalek::SigningKey::from_bytes(&sk);
                let pk = signing.verifying_key().to_bytes().to_vec();
                let sk_vec = sk.to_vec();
                sk.zeroize();
                return Ok((sk_vec, pk));
            }
        }
        Err(CryptoError::InsufficientRandomness)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        shared_stateless_libcrux()?.verify_signature(alg, data, pk, signature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        shared_stateless_libcrux()?.sign(alg, data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        let mut hpke = map_hpke_config(config, &self.entropy);
        let pk_r = hpke_rs::HpkePublicKey::new(pk_r.to_vec());
        let (kem_output, ciphertext) = hpke
            .seal(&pk_r, info, aad, ptxt, None, None, None)
            .map_err(|e| match e {
                hpke_rs::HpkeError::InvalidConfig => CryptoError::SenderSetupError,
                _ => CryptoError::HpkeEncryptionError,
            })?;
        Ok(HpkeCiphertext {
            kem_output: kem_output.into(),
            ciphertext: ciphertext.into(),
        })
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        shared_stateless_libcrux()?.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        let mut hpke = map_hpke_config(config, &self.entropy);
        let pk_r = hpke_rs::HpkePublicKey::new(pk_r.to_vec());
        let (enc, ctx) = hpke
            .setup_sender(&pk_r, info, None, None, None)
            .map_err(|_| CryptoError::SenderSetupError)?;
        ctx.export(exporter_context, exporter_length)
            .map_err(|_| CryptoError::ExporterError)
            .map(|exported| (enc, exported.into()))
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        shared_stateless_libcrux()?.hpke_setup_receiver_and_export(
            config,
            enc,
            sk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        shared_stateless_libcrux()?.derive_hpke_keypair(config, ikm)
    }
}

/// [`OpenMlsProvider`] implementation whose [`OpenMlsRand`] and [`OpenMlsCrypto`]
/// draw all randomness strictly from an injected [`SimEntropy`] handle.
pub struct SeededOpenMlsCryptoProvider<S = MemoryStorage> {
    crypto: SeededOpenMlsCrypto,
    rand: SimOpenMlsRand,
    storage: S,
}

impl<S: fmt::Debug> fmt::Debug for SeededOpenMlsCryptoProvider<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeededOpenMlsCryptoProvider")
            .field("storage", &self.storage)
            .finish_non_exhaustive()
    }
}

impl SeededOpenMlsCryptoProvider<MemoryStorage> {
    pub fn new(entropy: Arc<dyn SimEntropy>) -> Self {
        Self::with_storage(entropy, MemoryStorage::default())
    }

    pub fn in_memory(entropy: Arc<dyn SimEntropy>) -> Self {
        Self::new(entropy)
    }
}

impl<S> SeededOpenMlsCryptoProvider<S> {
    pub fn with_storage(entropy: Arc<dyn SimEntropy>, storage: S) -> Self {
        Self {
            crypto: SeededOpenMlsCrypto::new(Arc::clone(&entropy)),
            rand: SimOpenMlsRand::new(entropy),
            storage,
        }
    }

    pub fn into_storage(self) -> S {
        self.storage
    }
}

impl<S: StorageProvider<CURRENT_VERSION>> OpenMlsProvider for SeededOpenMlsCryptoProvider<S> {
    type CryptoProvider = SeededOpenMlsCrypto;
    type RandProvider = SimOpenMlsRand;
    type StorageProvider = S;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.rand
    }
}

// ---------------------------------------------------------------------------
// BUGGIFY Controller & Macro
// ---------------------------------------------------------------------------

enum BuggifyPolicy {
    EnabledSites(BTreeSet<String>),
    SeededProbability {
        entropy: Box<ChaChaSimEntropy>,
        probability_ppm: u32,
    },
}

/// Thread-local fault-injection controller consulted by [`crate::buggify!`]
/// when compiled with `feature = "sim"`.
pub struct BuggifyController {
    policy: BuggifyPolicy,
    hit_counts: BTreeMap<String, u64>,
}

impl fmt::Debug for BuggifyController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuggifyController")
            .field("hit_counts", &self.hit_counts)
            .finish_non_exhaustive()
    }
}

thread_local! {
    static BUGGIFY_CONTROLLER: RefCell<Option<BuggifyController>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previous thread-local [`BuggifyController`] on drop.
pub struct BuggifyGuard {
    prev: Option<BuggifyController>,
}

impl Drop for BuggifyGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        BUGGIFY_CONTROLLER.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

impl BuggifyController {
    /// Create a controller that deterministically fires whenever any site in `sites` is evaluated.
    pub fn enabled_sites(sites: &[&str]) -> Self {
        Self {
            policy: BTreeSet::from_iter(sites.iter().map(|s| (*s).to_string())).into(),
            hit_counts: BTreeMap::new(),
        }
    }

    /// Create a swarm controller firing with `probability_ppm / 1_000_000` driven by `seed`.
    pub fn seeded_probability(seed: u64, probability_ppm: u32) -> Self {
        Self {
            policy: BuggifyPolicy::SeededProbability {
                entropy: Box::new(ChaChaSimEntropy::from_seed(seed, b"buggify-controller")),
                probability_ppm: probability_ppm.min(1_000_000),
            },
            hit_counts: BTreeMap::new(),
        }
    }

    /// Install `self` on the current thread until the returned [`BuggifyGuard`] drops.
    pub fn install(self) -> BuggifyGuard {
        let prev = BUGGIFY_CONTROLLER.with(|slot| slot.borrow_mut().replace(self));
        BuggifyGuard { prev }
    }

    /// Run `f` with deterministic firing enabled for `sites` on the current thread.
    pub fn with_enabled_sites<R>(sites: &[&str], f: impl FnOnce() -> R) -> R {
        let _guard = Self::enabled_sites(sites).install();
        f()
    }

    /// Run `f` with seeded probabilistic firing (`probability_ppm / 1_000_000`), returning
    /// `(result, hit_counts_by_site)`.
    pub fn with_seeded_probability<R>(
        seed: u64,
        probability_ppm: u32,
        f: impl FnOnce() -> R,
    ) -> (R, BTreeMap<String, u64>) {
        let prev = BUGGIFY_CONTROLLER.with(|slot| {
            slot.borrow_mut()
                .replace(Self::seeded_probability(seed, probability_ppm))
        });
        struct Restore(Option<BuggifyController>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let prev = self.0.take();
                BUGGIFY_CONTROLLER.with(|slot| {
                    *slot.borrow_mut() = prev;
                });
            }
        }
        let mut restore = Restore(prev);
        let out = f();
        let counts = BUGGIFY_CONTROLLER.with(|slot| {
            let prev_inner = restore.0.take();
            let finished = std::mem::replace(&mut *slot.borrow_mut(), prev_inner);
            finished.map(|c| c.hit_counts).unwrap_or_default()
        });
        (out, counts)
    }

    /// Snapshot hit counts recorded on the current thread's active controller.
    pub fn hit_counts() -> BTreeMap<String, u64> {
        BUGGIFY_CONTROLLER.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|c| c.hit_counts.clone())
                .unwrap_or_default()
        })
    }

    /// Drain hit counts recorded on the current thread's active controller.
    pub fn take_hits() -> BTreeMap<String, u64> {
        BUGGIFY_CONTROLLER.with(|slot| {
            slot.borrow_mut()
                .as_mut()
                .map(|controller| std::mem::take(&mut controller.hit_counts))
                .unwrap_or_default()
        })
    }

    /// Evaluate whether `site` fires on the current thread.
    pub fn should_fire(site: &'static str) -> bool {
        BUGGIFY_CONTROLLER.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(ctrl) = borrow.as_mut() else {
                return false;
            };
            let fired = match &ctrl.policy {
                BuggifyPolicy::EnabledSites(set) => set.contains(site),
                BuggifyPolicy::SeededProbability {
                    entropy,
                    probability_ppm,
                } => {
                    if *probability_ppm == 0 {
                        false
                    } else if *probability_ppm >= 1_000_000 {
                        true
                    } else {
                        let mut b = [0u8; 4];
                        entropy.fill_bytes(&mut b);
                        (u32::from_le_bytes(b) % 1_000_000) < *probability_ppm
                    }
                }
            };
            if fired {
                *ctrl.hit_counts.entry(site.to_string()).or_insert(0) += 1;
            }
            fired
        })
    }
}

impl From<BTreeSet<String>> for BuggifyPolicy {
    fn from(set: BTreeSet<String>) -> Self {
        Self::EnabledSites(set)
    }
}

#[cfg(feature = "sim")]
static SIM_SQLITE_VFS_NAME: OnceLock<&'static str> = OnceLock::new();

/// Register a custom SQLite VFS name used by native `MlsAccountDb` connections in simulation.
#[cfg(feature = "sim")]
pub fn set_sim_sqlite_vfs_name(vfs_name: &'static str) {
    let _ = SIM_SQLITE_VFS_NAME.set(vfs_name);
}

/// Active simulation SQLite VFS name, if registered.
#[cfg(feature = "sim")]
pub fn sim_sqlite_vfs_name() -> Option<&'static str> {
    SIM_SQLITE_VFS_NAME.get().copied()
}
/// Fault-injection hook point. Compiles to `false` unless `feature = "sim"` is enabled
/// and a thread-local [`BuggifyController`] fires for `$site`.
#[cfg(feature = "sim")]
#[macro_export]
macro_rules! buggify {
    ($site:literal) => {
        $crate::sim_hooks::BuggifyController::should_fire($site)
    };
}

/// Fault-injection hook point (no-op `false` when `feature = "sim"` is disabled).
#[cfg(not(feature = "sim"))]
#[macro_export]
macro_rules! buggify {
    ($site:literal) => {{
        let _ = $site;
        false
    }};
}
