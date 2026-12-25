//! Backups while a member's own server is down.
//!
//! A backup write addresses every member's newest mailbox epoch, which takes the member's own
//! server and `mls-ds` to prove ([CB-28]). While that server does not answer, nobody in the
//! conversation could back up what is written there.
//!
//! During such an outage a backup write may go on addressing the epoch that this device last
//! accepted from both sources ([CB-29]), as long as `mls-ds` still reports exactly that epoch as
//! the newest one, attested by the same chat device, and that device as current. Nothing newer is
//! accepted: a member who rotates during the outage waits for their server. So does one with a
//! device that this device saw revoked, or removed from a shared group, after both sources last
//! reported the epoch: the member may have rotated since, away from what that device holds.
//!
//! What this gives up, for as long as the outage lasts, is the second opinion on whether the
//! accepted epoch is still the newest, and on whether a device in a shared group was revoked.
//!
//! Only backup writes do this, and only after this device itself has found that server down.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use labyrinth::mailbox::EpochPublic;
use labyrinth::store::ChatDeviceKey;

use super::{LocalConversationAuthority, LocallyCheckedDirectory};

/// The `(seq, head)` of a member's epoch that this device accepted.
type AcceptedEpoch = (u64, [u8; 32]);

/// An epoch that both sources reported.
struct Reported {
    epoch: AcceptedEpoch,
    attester: [u8; 32],
    /// The member's devices known to be removed before the epoch was read.
    removed: Vec<[u8; 32]>,
}

impl Reported {
    fn new(epoch: &EpochPublic, removed: Vec<[u8; 32]>) -> Self {
        Self {
            epoch: (epoch.seq, epoch.head),
            attester: epoch.attestation.transport_public_key,
            removed,
        }
    }

    /// The head of an epoch does not cover who attested it.
    fn digest(mut self) -> [u8; 32] {
        use sha2::Digest as _;
        self.removed.sort_unstable();
        let mut hash = sha2::Sha256::new();
        hash.update(self.epoch.0.to_be_bytes());
        hash.update(self.epoch.1);
        hash.update(self.attester);
        for key in self.removed {
            hash.update(key);
        }
        hash.finalize().into()
    }
}

/// What the backup write in progress may address without a member's own server.
#[derive(Default)]
pub struct MemberOutage(Mutex<State>);

#[derive(Default)]
struct State {
    /// `None` outside a backup write.
    accepted: Option<BTreeMap<String, AcceptedEpoch>>,
    /// Whether each member's server is down, asked at most once per write. One found down is not
    /// asked again in this session, so that a server that hangs costs one wait and not one for
    /// every message.
    down: BTreeMap<String, bool>,
    /// What both sources reported in this write, until the device that attested it is proven too.
    unattested: BTreeMap<String, Reported>,
    /// Some member's devices were read without their server.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    devices_bridged: bool,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    sender_refused: bool,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    stopped_last_write: bool,
}

impl MemberOutage {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `did`'s server was found down, so that a backup write need not ask it again.
    fn is_known(&self, did: &str) -> bool {
        let state = self.state();
        state.accepted.is_some() && state.down.get(did) == Some(&true)
    }

    fn is_write_in_progress(&self) -> bool {
        self.state().accepted.is_some()
    }

    /// The write in progress could not prove a message's sender.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn refuse_sender(&self) {
        let mut state = self.state();
        state.sender_refused = state.devices_bridged;
    }

    /// Whether the last write stopped at a message whose sender only a server that is down may
    /// still prove.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn refused_sender(&self) -> bool {
        self.state().sender_refused
    }

    /// Whether the last write needed a member whose server is down and could not address them.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn stopped_last_write(&self) -> bool {
        self.state().stopped_last_write
    }
}

/// One backup write. Dropping it ends what [`MemberOutage`] allows.
pub(super) struct BackupWrite(Option<Arc<dyn LocalConversationAuthority>>);

impl BackupWrite {
    pub(super) fn begin(
        authority: Option<Arc<dyn LocalConversationAuthority>>,
        accepted: BTreeMap<String, AcceptedEpoch>,
    ) -> Self {
        if let Some(outage) = authority.as_deref().and_then(|a| a.member_outage()) {
            let mut state = outage.state();
            let mut down = std::mem::take(&mut state.down);
            down.retain(|_, down| *down);
            *state = State {
                accepted: Some(accepted),
                down,
                ..State::default()
            };
        }
        Self(authority)
    }
}

impl Drop for BackupWrite {
    fn drop(&mut self) {
        if let Some(outage) = self.0.as_deref().and_then(|a| a.member_outage()) {
            outage.state().accepted = None;
        }
    }
}

fn is_current(devices: &[ChatDeviceKey], key: &[u8; 32]) -> bool {
    devices
        .iter()
        .any(|device| device.key == *key && device.is_current())
}

fn local_error(error: crate::orchestrator::error::OrchestratorError) -> labyrinth::Error {
    labyrinth::Error::Backend(format!("local device evidence: {error}"))
}

impl LocallyCheckedDirectory {
    /// The error of a read that is not attempted again, because `did`'s server was found down.
    pub(super) fn known_outage(&self, did: &str) -> Option<labyrinth::Error> {
        self.authority
            .member_outage()?
            .is_known(did)
            .then(|| labyrinth::Error::Backend(format!("the server of {did} is down")))
    }

    /// The devices of `did` known to be removed, for a backup write about to read the epoch.
    pub(super) async fn removed_before_read(&self, did: &str) -> Option<Vec<[u8; 32]>> {
        if !self.authority.member_outage()?.is_write_in_progress() {
            return None;
        }
        // Without them the member only waits for their server in an outage.
        self.removed_keys(did).await.ok()
    }

    /// Both sources report `epoch`.
    pub(super) fn epoch_reported(&self, did: &str, epoch: &EpochPublic, removed: Vec<[u8; 32]>) {
        if let Some(outage) = self.authority.member_outage() {
            let reported = Reported::new(epoch, removed);
            outage.state().unattested.insert(did.to_owned(), reported);
        }
    }

    /// Both sources report `devices`, and shared groups hold `leaves`. Notes the epoch they
    /// reported, if one of these devices attested it.
    pub(super) async fn devices_reported(
        &self,
        did: &str,
        devices: &[ChatDeviceKey],
        leaves: &BTreeSet<[u8; 32]>,
    ) {
        let Some(outage) = self.authority.member_outage() else {
            return;
        };
        let Some(reported) = outage.state().unattested.remove(did) else {
            return;
        };
        if !is_current(devices, &reported.attester) {
            return;
        }
        let mut confirmed = reported.digest().to_vec();
        confirmed.extend(leaves.iter().flatten());
        let confirmed = self.authority.set_confirmed_epoch(did, confirmed);
        if let Err(error) = confirmed.await {
            tracing::warn!(did, %error, "labyrinth: could not note a confirmed mailbox epoch");
        }
    }

    /// What [`Self::devices_reported`] last noted: the digest and the leaves.
    async fn confirmed(&self, did: &str) -> labyrinth::Result<([u8; 32], Vec<[u8; 32]>)> {
        let confirmed = self.authority.confirmed_epoch(did).await;
        let confirmed = confirmed.map_err(local_error)?.unwrap_or_default();
        let mut keys = confirmed
            .chunks_exact(32)
            .filter_map(|key| key.try_into().ok());
        let digest = keys.next().ok_or_else(|| {
            labyrinth::Error::Backend("both sources never reported the accepted epoch".into())
        })?;
        Ok((digest, keys.collect()))
    }

    async fn removed_keys(&self, did: &str) -> labyrinth::Result<Vec<[u8; 32]>> {
        let removed = self.authority.known_revoked_chat_device_keys(did).await;
        Ok(removed
            .map_err(local_error)?
            .into_iter()
            .map(|(key, _)| key)
            .collect())
    }

    /// `did`'s newest epoch, when a backup write may address it without `did`'s own server.
    /// `None` keeps the error of the two-source read.
    pub(super) async fn epoch_during_outage(&self, did: &str) -> Option<EpochPublic> {
        self.during_outage(did, |ds, accepted| async move {
            self.accepted_epoch(ds, did, accepted).await
        })
        .await
    }

    /// The chat devices that may vouch for `did`: the one that attested the epoch of
    /// [`Self::epoch_during_outage`], and those that a chat they share holds as members.
    pub(super) async fn device_keys_during_outage(&self, did: &str) -> Option<Vec<ChatDeviceKey>> {
        self.during_outage(did, |ds, accepted| async move {
            let epoch = self.accepted_epoch(ds, did, accepted).await?;
            self.vouched_devices(ds, did, &epoch).await
        })
        .await
    }

    /// Whether `did`'s server reports the repository as gone without a verified deletion.
    pub(super) async fn is_unproven_tombstone(&self, did: &str) -> labyrinth::Result<bool> {
        let local = |error| labyrinth::Error::Backend(format!("PDS repo tombstone check: {error}"));
        Ok(self
            .authority
            .is_pds_repo_tombstoned(did)
            .await
            .map_err(local)?
            && self
                .authority
                .verified_deleted_account_ms(did)
                .await
                .map_err(local)?
                .is_none())
    }

    async fn during_outage<'a, T, F>(
        &'a self,
        did: &str,
        read: impl FnOnce(&'a dyn labyrinth::store::MailboxDirectory, AcceptedEpoch) -> F,
    ) -> Option<T>
    where
        F: std::future::Future<Output = labyrinth::Result<T>>,
    {
        let ds = self.ds.as_deref()?;
        let outage = self.authority.member_outage()?;
        let (accepted, known) = {
            let state = outage.state();
            let accepted = state.accepted.as_ref()?.get(did).copied();
            (accepted, state.down.get(did).copied())
        };
        let down = match known {
            Some(down) => down,
            None => {
                let down = self.authority.is_member_server_down(did).await;
                outage.state().down.insert(did.to_owned(), down);
                down
            }
        };
        if !down {
            return None;
        }
        let read = match accepted {
            Some(accepted) => read(ds, accepted).await,
            None => Err(labyrinth::Error::Backend(
                "this device never addressed the member".into(),
            )),
        };
        match read {
            Ok(read) => Some(read),
            Err(error) => {
                tracing::warn!(did, %error, "labyrinth: a backup waits for a member's server");
                outage.state().stopped_last_write = true;
                None
            }
        }
    }

    /// The epoch this device accepted, if `mls-ds` still reports that one as the newest.
    async fn accepted_epoch(
        &self,
        ds: &dyn labyrinth::store::MailboxDirectory,
        did: &str,
        (seq, head): AcceptedEpoch,
    ) -> labyrinth::Result<EpochPublic> {
        let epoch = ds
            .latest(did)
            .await?
            .ok_or(labyrinth::Error::NotFound("epoch"))?;
        epoch.verify(did, None)?;
        let (chain, floor_seq) = ds
            .epoch_chain(did)
            .await?
            .ok_or(labyrinth::Error::NotFound("epoch"))?;
        let newest = labyrinth_protocol::verify_epoch_public_chain(did, &chain, floor_seq)
            .map_err(|error| labyrinth::Error::Backend(format!("mls-ds epoch chain: {error}")))?
            .latest;
        if (epoch.seq, epoch.head) != (seq, head) || (newest.seq, newest.head) != (seq, head) {
            return Err(labyrinth::Error::Backend(format!(
                "mls-ds reports epoch {}, not the accepted epoch {seq}",
                newest.seq.max(epoch.seq)
            )));
        }
        let now = Reported::new(&epoch, self.removed_keys(did).await?).digest();
        if self.confirmed(did).await?.0 != now {
            return Err(labyrinth::Error::Backend(
                "the accepted epoch has another attester, or a device was removed since".into(),
            ));
        }
        // A chat's group may already prove a newer epoch.
        self.check_epoch_floor(did, &epoch).await.map_err(|error| {
            labyrinth::Error::Backend(format!("the accepted epoch is outdated: {error}"))
        })?;
        Ok(epoch)
    }

    async fn vouched_devices(
        &self,
        ds: &dyn labyrinth::store::MailboxDirectory,
        did: &str,
        epoch: &EpochPublic,
    ) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        let mut devices = ds.device_transport_keys(did).await?;
        let removed: BTreeMap<[u8; 32], u64> = self
            .authority
            .known_revoked_chat_device_keys(did)
            .await
            .map_err(local_error)?
            .into_iter()
            .collect();
        let leaves: BTreeSet<[u8; 32]> = self
            .authority
            .shared_group_leaf_entries(did)
            .await
            .map_err(local_error)?
            .into_iter()
            .flatten()
            .map(|(_, leaf)| leaf)
            .collect();
        let (_, confirmed) = self.confirmed(did).await?;
        if confirmed.iter().any(|leaf| !leaves.contains(leaf)) {
            return Err(labyrinth::Error::Backend(
                "a device left a shared MLS group since both sources reported the epoch".into(),
            ));
        }
        for leaf in &leaves {
            if !removed.contains_key(leaf) && !is_current(&devices, leaf) {
                return Err(labyrinth::Error::Backend(
                    "chat device directory omits or revokes a live shared MLS group leaf".into(),
                ));
            }
        }
        let attester = epoch.attestation.transport_public_key;
        devices.retain_mut(|device| match removed.get(&device.key) {
            Some(&at_ms) => {
                device.removed_at = Some(device.removed_at.map_or(at_ms, |ds| ds.min(at_ms)));
                true
            }
            None => device.is_current() && (device.key == attester || leaves.contains(&device.key)),
        });
        if !is_current(&devices, &attester) {
            return Err(labyrinth::Error::Backend(
                "the device that attested the accepted epoch is not current".into(),
            ));
        }
        if let Some(outage) = self.authority.member_outage() {
            outage.state().devices_bridged = true;
        }
        Ok(devices)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{LocalGroupSnapshot, Result};
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use labyrinth::sign::TransportSigner;
    use labyrinth::store::MailboxDirectory;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const DID: &str = "did:plc:member";

    struct Attester(SigningKey);

    impl TransportSigner for Attester {
        fn transport_public_key(&self) -> [u8; 32] {
            self.0.verifying_key().to_bytes()
        }
        fn sign_transport(&self, message: &[u8]) -> [u8; 64] {
            self.0.sign(message).to_bytes()
        }
    }

    fn backend_error() -> labyrinth::Error {
        labyrinth::Error::Backend("the member's server is down".into())
    }

    /// `attester`'s epochs `0..=newest` of [`DID`].
    fn epochs(attester: &Attester, newest: u64) -> Vec<EpochPublic> {
        let mut epochs: Vec<(EpochPublic, _)> = Vec::new();
        for seq in 0..=newest {
            let keys = labyrinth::mailbox::MailboxKeys::derive(&[seq as u8 + 1; 32], seq);
            let previous = epochs.last();
            let epoch = EpochPublic::sign(
                DID,
                seq,
                &keys,
                [9; 32],
                previous.map(|(epoch, _)| epoch.head),
                previous.map(|(_, secret)| secret),
                attester,
            )
            .unwrap();
            epochs.push((epoch, keys.sig_secret.clone()));
        }
        epochs.into_iter().map(|(epoch, _)| epoch).collect()
    }

    /// A directory that answers with `epochs`, or fails when there are none.
    struct Directory {
        epochs: Vec<EpochPublic>,
        devices: Vec<ChatDeviceKey>,
        error: fn() -> labyrinth::Error,
        asked: Arc<AtomicUsize>,
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl MailboxDirectory for Directory {
        async fn latest(&self, _: &str) -> labyrinth::Result<Option<EpochPublic>> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            match self.epochs.last() {
                Some(epoch) => Ok(Some(epoch.clone())),
                None => Err((self.error)()),
            }
        }
        async fn epoch(&self, _: &str, _: u64) -> labyrinth::Result<Option<EpochPublic>> {
            Err((self.error)())
        }
        async fn epoch_chain(
            &self,
            _: &str,
        ) -> labyrinth::Result<Option<(Vec<labyrinth_protocol::EpochPublicHeader>, u64)>> {
            let chain = self.epochs.iter().map(EpochPublic::to_protocol_header);
            Ok(Some((chain.collect(), 0)))
        }
        async fn device_transport_keys(&self, _: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
            Ok(self.devices.clone())
        }
    }

    #[derive(Default)]
    struct Phone {
        outage: MemberOutage,
        server_is_up: bool,
        revoked: Vec<([u8; 32], u64)>,
        confirmed: Mutex<Option<Vec<u8>>>,
        /// The member's server says that the account is gone, and nothing proves it.
        says_it_is_gone: bool,
        leaves: Vec<[u8; 32]>,
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl LocalConversationAuthority for Phone {
        async fn current_group_snapshot(
            &self,
            _: &str,
            _: Option<&str>,
        ) -> Result<Option<LocalGroupSnapshot>> {
            Ok(None)
        }
        async fn chat_device_authorization(
            &self,
            _: &str,
        ) -> Result<(Option<Vec<[u8; 32]>>, Vec<([u8; 32], u64)>)> {
            if self.says_it_is_gone {
                return Ok((None, Vec::new()));
            }
            Err(crate::orchestrator::error::OrchestratorError::Api(
                "HTTP 503".into(),
            ))
        }
        async fn is_pds_repo_tombstoned(&self, _: &str) -> Result<bool> {
            Ok(self.says_it_is_gone)
        }
        async fn shared_group_leaf_entries(
            &self,
            _: &str,
        ) -> Result<Option<Vec<(Option<String>, [u8; 32])>>> {
            Ok(Some(self.leaves.iter().map(|leaf| (None, *leaf)).collect()))
        }
        fn member_outage(&self) -> Option<&MemberOutage> {
            Some(&self.outage)
        }
        async fn is_member_server_down(&self, _: &str) -> bool {
            !self.server_is_up
        }
        async fn known_revoked_chat_device_keys(&self, _: &str) -> Result<Vec<([u8; 32], u64)>> {
            Ok(self.revoked.clone())
        }
        async fn confirmed_epoch(&self, _: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.confirmed.lock().unwrap().clone())
        }
        async fn set_confirmed_epoch(&self, _: &str, confirmed: Vec<u8>) -> Result<()> {
            *self.confirmed.lock().unwrap() = Some(confirmed);
            Ok(())
        }
    }

    struct Case {
        accepted: Option<AcceptedEpoch>,
        ds: Directory,
        phone: Phone,
        error: fn() -> labyrinth::Error,
        /// Whether a backup write is in progress.
        writing: bool,
        /// How often both sources were asked for an epoch.
        asked: Arc<AtomicUsize>,
    }

    impl Case {
        /// Epoch 1, which `attester` attested, is accepted, confirmed and all `mls-ds` reports.
        fn new(attester: &Attester) -> Self {
            let epochs = epochs(attester, 1);
            let mut case = Self {
                accepted: Some((1, epochs[1].head)),
                ds: Directory {
                    epochs,
                    devices: vec![
                        ChatDeviceKey::current(attester.transport_public_key()),
                        ChatDeviceKey::current([5; 32]),
                    ],
                    error: backend_error,
                    asked: Arc::default(),
                },
                asked: Arc::default(),
                phone: Phone::default(),
                error: backend_error,
                writing: true,
            };
            case.confirm();
            case
        }

        /// Both sources reported epoch 1 after this device learned of the removals so far.
        fn confirm(&mut self) {
            let removed = self.phone.revoked.iter().map(|(key, _)| *key).collect();
            let digest = Reported::new(&self.ds.epochs[1], removed).digest();
            let confirmed = [&[digest], self.phone.leaves.as_slice()].concat();
            *self.phone.confirmed.get_mut().unwrap() = Some(confirmed.concat());
        }

        /// The epoch and the devices the write addresses, and whether it waits for the member.
        async fn run(self) -> (Option<u64>, Option<Vec<[u8; 32]>>, bool) {
            let writing = self.writing;
            let (directory, write) = self.start();
            let _write = writing.then_some(write);
            let epoch = directory.latest(DID).await.ok().flatten();
            let devices = directory.device_transport_keys(DID).await.ok();
            (
                epoch.map(|epoch| epoch.seq),
                devices.map(|devices| devices.iter().map(|device| device.key).collect()),
                directory
                    .authority
                    .member_outage()
                    .unwrap()
                    .stopped_last_write(),
            )
        }

        fn start(self) -> (LocallyCheckedDirectory, BackupWrite) {
            let authority: Arc<dyn LocalConversationAuthority> = Arc::new(self.phone);
            let directory = LocallyCheckedDirectory {
                inner: Box::new(Directory {
                    epochs: Vec::new(),
                    devices: Vec::new(),
                    error: self.error,
                    asked: self.asked,
                }),
                ds: Some(Box::new(self.ds)),
                authority: authority.clone(),
            };
            let write = BackupWrite::begin(
                Some(authority),
                self.accepted
                    .map(|epoch| (DID.to_owned(), epoch))
                    .into_iter()
                    .collect(),
            );
            (directory, write)
        }
    }

    fn attester() -> Attester {
        Attester(SigningKey::from_bytes(&[7; 32]))
    }

    #[tokio::test]
    async fn the_accepted_epoch_is_addressed_under_the_devices_a_group_vouches_for() {
        let attester = attester();
        let key = attester.transport_public_key();

        let case = Case::new(&attester);
        assert_eq!(case.run().await, (Some(1), Some(vec![key]), false));

        let mut case = Case::new(&attester);
        case.ds.devices.push(ChatDeviceKey::current([6; 32]));
        case.phone.leaves = vec![key, [5; 32]];
        assert_eq!(
            case.run().await,
            (Some(1), Some(vec![key, [5; 32]]), false),
            "a member's other device sent what this device received in the group"
        );
    }

    #[tokio::test]
    async fn a_removal_waits_until_both_sources_report_the_epoch_after_it() {
        let attester = attester();
        let key = attester.transport_public_key();

        let mut case = Case::new(&attester);
        case.phone.revoked = vec![([5; 32], 40)];
        assert_eq!(case.run().await, (None, None, true));

        let mut case = Case::new(&attester);
        case.phone.revoked = vec![([5; 32], 40)];
        case.confirm();
        case.phone.revoked.push(([6; 32], 50));
        assert_eq!(case.run().await, (None, None, true), "another removal");

        let mut case = Case::new(&attester);
        case.phone.revoked = vec![([5; 32], 40)];
        case.phone.leaves = vec![key, [5; 32]];
        case.confirm();
        assert_eq!(case.run().await, (Some(1), Some(vec![key, [5; 32]]), false));
    }

    /// Its revocation may be what the member's server cannot tell.
    #[tokio::test]
    async fn a_device_gone_from_a_group_waits_until_both_sources_report_again() {
        let attester = attester();
        let key = attester.transport_public_key();
        let mut case = Case::new(&attester);
        case.phone.leaves = vec![key, [5; 32]];
        case.confirm();
        case.phone.leaves = vec![key];
        assert_eq!(case.run().await, (Some(1), None, true));

        let mut case = Case::new(&attester);
        case.phone.leaves = vec![key];
        case.confirm();
        case.phone.leaves.push([5; 32]);
        let devices = Some(vec![key, [5; 32]]);
        assert_eq!(case.run().await, (Some(1), devices, false), "a new device");
    }

    #[tokio::test]
    async fn an_account_not_proven_gone_waits() {
        let mut case = Case::new(&attester());
        case.phone.says_it_is_gone = true;
        case.accepted = None;
        assert_eq!(case.run().await, (None, None, true));
    }

    /// `mls-ds` could name a device of its own behind keys that a removed device holds.
    #[tokio::test]
    async fn an_epoch_attested_by_another_device_waits() {
        let mut case = Case::new(&attester());
        let other = Attester(SigningKey::from_bytes(&[8; 32]));
        case.ds.epochs = epochs(&other, 1);
        case.ds.devices = vec![ChatDeviceKey::current(other.transport_public_key())];
        assert_eq!(case.accepted, Some((1, case.ds.epochs[1].head)));
        assert_eq!(case.run().await, (None, None, true));
    }

    #[tokio::test]
    async fn both_sources_confirm_an_epoch_only_with_the_device_that_attested_it() {
        let attester = attester();
        let key = attester.transport_public_key();
        let epoch = &epochs(&attester, 1)[1];
        let removed = vec![[6; 32]];
        for (devices, confirms) in [
            (vec![ChatDeviceKey::current(key)], true),
            (vec![ChatDeviceKey::revoked(key, 40, None)], false),
            (vec![ChatDeviceKey::current([5; 32])], false),
        ] {
            let mut case = Case::new(&attester);
            *case.phone.confirmed.get_mut().unwrap() = None;
            let (directory, _write) = case.start();
            directory.epoch_reported(DID, epoch, removed.clone());
            let leaves = BTreeSet::from([[5; 32]]);
            directory.devices_reported(DID, &devices, &leaves).await;
            let digest = Reported::new(epoch, removed.clone()).digest();
            let expected = [digest, [5; 32]].concat();
            assert_eq!(
                directory.authority.confirmed_epoch(DID).await.unwrap(),
                confirms.then_some(expected)
            );
        }
    }

    #[tokio::test]
    async fn a_removed_device_vouches_for_nothing_after_its_removal() {
        let attester = attester();
        let mut case = Case::new(&attester);
        case.phone.revoked = vec![([5; 32], 40)];
        case.confirm();
        let (directory, _write) = case.start();
        let devices = directory.device_transport_keys(DID).await.unwrap();
        let removed = devices.iter().find(|device| device.key == [5; 32]);
        assert_eq!(removed.unwrap().removed_at, Some(40));
    }

    /// A server that hangs must not be waited for again with every message.
    #[tokio::test]
    async fn a_server_found_down_is_not_asked_again() {
        let attester = attester();
        let case = Case::new(&attester);
        let accepted = BTreeMap::from([(DID.to_owned(), case.accepted.unwrap())]);
        let asked = case.asked.clone();
        let (directory, write) = case.start();
        for _ in 0..3 {
            directory.latest(DID).await.unwrap();
            directory.device_transport_keys(DID).await.unwrap();
        }
        drop(write);
        let _next = BackupWrite::begin(Some(directory.authority.clone()), accepted);
        directory.latest(DID).await.unwrap();
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn an_epoch_nobody_else_proves_waits() {
        let attester = attester();
        let waits = (None, None, true);

        let mut case = Case::new(&attester);
        case.accepted = None;
        assert_eq!(case.run().await, waits, "never accepted before");

        let mut case = Case::new(&attester);
        case.ds.epochs = epochs(&attester, 2);
        assert_eq!(case.run().await, waits, "mls-ds reports a newer one");

        let mut case = Case::new(&attester);
        case.ds.epochs = epochs(&attester, 0);
        assert_eq!(case.run().await, waits, "mls-ds reports an older one");

        let mut case = Case::new(&attester);
        case.accepted = Some((1, [1; 32]));
        assert_eq!(case.run().await, waits, "mls-ds reports another one");

        let mut case = Case::new(&attester);
        case.ds.epochs.clear();
        assert_eq!(case.run().await, waits, "mls-ds fails too");
    }

    #[tokio::test]
    async fn a_device_nobody_vouches_for_is_not_addressed() {
        let attester = attester();
        let key = attester.transport_public_key();
        let waits = (Some(1), None, true);

        let mut case = Case::new(&attester);
        case.ds.devices[0] = ChatDeviceKey::revoked(key, 1, None);
        assert_eq!(case.run().await, waits, "mls-ds reports it as removed");

        let mut case = Case::new(&attester);
        case.ds.devices.remove(0);
        assert_eq!(case.run().await, waits, "mls-ds does not report it");

        let mut case = Case::new(&attester);
        case.phone.revoked = vec![(key, 40)];
        case.confirm();
        assert_eq!(case.run().await, waits, "this device knows its removal");

        let mut case = Case::new(&attester);
        case.phone.leaves = vec![key, [6; 32]];
        assert_eq!(case.run().await, waits, "mls-ds hides another group leaf");
    }

    #[tokio::test]
    async fn nothing_but_an_outage_during_a_backup_write_is_bridged() {
        let attester = attester();
        let refused = (None, None, false);

        let mut case = Case::new(&attester);
        case.writing = false;
        assert_eq!(case.run().await, refused, "no backup write");

        let mut case = Case::new(&attester);
        case.phone.server_is_up = true;
        assert_eq!(case.run().await, refused, "the server answers this device");

        for error in [
            || labyrinth::Error::DirectoryFork { pds: 1, ds: 2 },
            || labyrinth::Error::BadSignature,
        ] {
            let mut case = Case::new(&attester);
            case.error = error;
            assert_eq!(case.run().await.0, None, "a proof that failed");
        }
    }
}
