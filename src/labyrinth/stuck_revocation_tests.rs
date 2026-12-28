//! What a device removal leaves behind when the backup key change fails partway.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use labyrinth::store::space::{SpaceError, SpaceRpc};

use super::*;
use crate::labyrinth::LabyrinthSession;

const DID: &str = "did:plc:stuckrevocation00000000000";
const CREDENTIAL: &[u8] = b"passkey-credential";
const PRF: [u8; 32] = [7; 32];

/// Fails the `fail_at`-th backend call once, or never answers it.
#[derive(Default)]
struct Faults {
    calls: Mutex<Vec<String>>,
    fail_at: Mutex<Option<usize>>,
    fail_nsid: Mutex<Option<String>>,
    hang: AtomicBool,
    hanging_call: tokio::sync::Notify,
    /// Answer this many writes with this name with 409 `ConcurrentWrite`.
    conflicts: Mutex<(String, usize)>,
}

impl Faults {
    async fn hit(&self, name: String) -> bool {
        let fail = {
            let mut calls = self.calls.lock().unwrap();
            calls.push(name.clone());
            *self.fail_at.lock().unwrap() == Some(calls.len() - 1)
                || self.fail_nsid.lock().unwrap().as_ref() == Some(&name)
        };
        if fail && self.hang.load(Ordering::SeqCst) {
            self.hanging_call.notify_one();
            std::future::pending::<()>().await;
        }
        fail
    }

    fn arm(&self, fail_at: Option<usize>, fail_nsid: Option<&str>) {
        self.calls.lock().unwrap().clear();
        *self.fail_at.lock().unwrap() = fail_at;
        *self.fail_nsid.lock().unwrap() = fail_nsid.map(str::to_owned);
    }
}

struct FaultySpace(Arc<dyn SpaceRpc>, Arc<Faults>);

fn outage() -> SpaceError {
    SpaceError::named(500, "InternalServerError", "injected outage")
}

/// `applyWrites` calls are told apart by what they write.
fn write_name(nsid: &str, payload: &[u8]) -> String {
    let parsed: serde_json::Value = serde_json::from_slice(payload).unwrap_or_default();
    let mut kinds: Vec<String> = parsed["writes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|w| {
            format!(
                "{}:{}",
                w["$type"]
                    .as_str()
                    .unwrap_or("")
                    .rsplit('#')
                    .next()
                    .unwrap_or(""),
                w["collection"]
                    .as_str()
                    .unwrap_or("")
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
            )
        })
        .collect();
    kinds.dedup();
    format!("{} {}", nsid.rsplit('.').next().unwrap(), kinds.join("+"))
}

#[async_trait::async_trait]
impl SpaceRpc for FaultySpace {
    async fn query(&self, nsid: &str, params: &[(&str, String)]) -> Result<Vec<u8>, SpaceError> {
        if self
            .1
            .hit(nsid.rsplit('.').next().unwrap().to_owned())
            .await
        {
            return Err(outage());
        }
        self.0.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        if self
            .1
            .hit(nsid.rsplit('.').next().unwrap().to_owned())
            .await
        {
            return Err(outage());
        }
        self.0.query_with_headers(nsid, params, headers).await
    }

    async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
        let name = write_name(nsid, payload);
        {
            let mut conflicts = self.1.conflicts.lock().unwrap();
            if conflicts.1 > 0 && conflicts.0 == name {
                conflicts.1 -= 1;
                return Err(SpaceError::named(409, "ConcurrentWrite", "injected"));
            }
        }
        if self.1.hit(name).await {
            return Err(outage());
        }
        self.0.procedure(nsid, payload).await
    }
}

struct FaultyGateway(MockSixEndpointGateway, Arc<Faults>);

#[async_trait::async_trait]
impl LabyrinthGateway for FaultyGateway {
    async fn submit_labyrinth(&self, request: LabyrinthRequest) -> Result<GatewayResponse, String> {
        let name = format!("ds:{}", request.nsid.rsplit('.').next().unwrap());
        if self.1.hit(name).await {
            return Err("injected outage".into());
        }
        self.0.submit_labyrinth(request).await
    }

    async fn submit_canonical(
        &self,
        request: PreparedRequest,
        headers: Vec<(String, String)>,
    ) -> Result<GatewayResponse, String> {
        self.0.submit_canonical(request, headers).await
    }
}

struct World {
    space: MemorySpaceHost,
    pds: MemoryPublicRepoHost,
    ds: Arc<Mutex<MockDsState>>,
    faults: Arc<Faults>,
    /// The device doing the removal.
    actor: SessionDeps,
    lost_chat_key: [u8; 32],
    code: String,
}

impl World {
    /// The actor and a lost device, a current recovery code and a passkey. The lost device's
    /// chat registration is already revoked, as `revokeDevice` leaves it.
    async fn new() -> Self {
        let world = Self::before_removal().await;
        world.revoke_registration(world.lost_chat_key);
        world
    }

    async fn before_removal() -> Self {
        let space = MemorySpaceHost::default();
        let pds = MemoryPublicRepoHost::default();
        let ds = Arc::new(Mutex::new(MockDsState::default()));
        let lost = build_deps(DID, "dev-lost", 31, ds.clone(), &space, &pds, None);
        let code = {
            let mut s = lost.clone().enable().await.unwrap();
            s.create_recovery_code().await.unwrap()
        };
        let faults = Arc::new(Faults::default());
        let mut actor = build_deps(DID, "dev-actor", 32, ds.clone(), &space, &pds, None);
        actor.space = Some(Arc::new(FaultySpace(
            actor.space.take().unwrap(),
            faults.clone(),
        )));
        actor.transport = Arc::new(
            GatewayXrpcTransport::new(
                Arc::new(FaultyGateway(
                    MockSixEndpointGateway {
                        actor_did: DID.to_owned(),
                        state: ds.clone(),
                    },
                    faults.clone(),
                )),
                actor.signer.clone(),
                DID.to_owned(),
                "dev-actor".to_owned(),
            )
            .with_home_ds_did("did:web:fixture-home.example".into()),
        );
        let mut s = actor
            .clone()
            .restore_with_recovery_code(&code)
            .await
            .unwrap();
        s.create_passkey_recovery(&PRF, CREDENTIAL).await.unwrap();
        let code = s.create_recovery_code().await.unwrap();
        Self {
            space,
            pds,
            ds,
            faults,
            actor,
            lost_chat_key: lost.signer.public_key(),
            code,
        }
    }

    fn revoke_registration(&self, key: [u8; 32]) {
        let mut ds = self.ds.lock().unwrap();
        ds.chat_keys.get_mut(DID).unwrap().retain(|k| *k != key);
    }

    fn device(&self, id: &str, seed: u8) -> SessionDeps {
        build_deps(DID, id, seed, self.ds.clone(), &self.space, &self.pds, None)
    }

    /// `revoke_device` in both clients: open the saved session, then rotate.
    /// `Ok(true)` when a replacement code came back.
    async fn remove(&self) -> Result<bool, String> {
        let mut s = self
            .actor
            .clone()
            .enable()
            .await
            .map_err(|e| e.to_string())?;
        let reports = s
            .revoke_chat_device(self.lost_chat_key)
            .await
            .map_err(|e| e.to_string())?;
        Ok(reports.iter().any(|r| r.rekeyed_recovery_code.is_some()))
    }

    async fn new_code(&self) -> Result<(), String> {
        let mut s = self
            .actor
            .clone()
            .enable()
            .await
            .map_err(|e| e.to_string())?;
        s.create_recovery_code()
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn old_code_works(&self) -> bool {
        self.device("dev-code", 41)
            .restore_with_recovery_code(&self.code)
            .await
            .is_ok()
    }

    async fn passkey_works(&self) -> bool {
        self.device("dev-passkey", 42)
            .restore_with_passkey_prf(CREDENTIAL, &PRF)
            .await
            .is_ok()
    }

    /// The removal is finished: nothing is pending and nothing is left to remove.
    async fn lost_device_is_out(&self) -> bool {
        let mut s = self.actor.clone().enable().await.unwrap();
        !s.has_pending_removals()
            && s.revoke_chat_device(self.lost_chat_key)
                .await
                .unwrap()
                .is_empty()
    }

    /// Stops a removal at the epoch write, after everything else succeeded.
    async fn interrupt_removal(&self) {
        self.faults.arm(None, Some(EPOCH_WRITE));
        self.remove().await.expect_err("the epoch write failed");
        self.faults.arm(None, None);
    }
}

const EPOCH_WRITE: &str = "applyWrites create:epoch+create:epochMember";
const STAMP_WRITE: &str = "applyWrites update:device";
const SWEEP_SHARDS: usize = 8;

/// Fails every backend call of a removal once, in turn. Whatever failed: the old recovery
/// methods work until the new keys exist, a retry finishes the removal, and so does asking for a
/// new recovery code instead.
async fn sweep(shard: usize) {
    let mut interrupted = 0;
    for fail_at in (shard..).step_by(SWEEP_SHARDS) {
        let world = World::new().await;
        world.faults.arm(Some(fail_at), None);
        let first = world.remove().await;
        let calls = world.faults.calls.lock().unwrap().clone();
        world.faults.arm(None, None);
        let Some(call) = calls.get(fail_at) else {
            break;
        };
        let at = format!("call {fail_at} ({call}): {first:?}");
        if first.is_ok() {
            assert_eq!(first, Ok(true), "{at}: the replacement code is reported");
            assert!(world.lost_device_is_out().await, "{at}");
            continue;
        }
        interrupted += 1;
        assert_eq!(world.remove().await, Ok(true), "{at}: retry");
        assert!(world.lost_device_is_out().await, "{at}: retry");
        assert_eq!(world.new_code().await, Ok(()), "{at}: code after the retry");

        // A restore adds a device, so each question gets its own world.
        let failed = || async {
            let world = World::new().await;
            world.faults.arm(Some(fail_at), None);
            assert!(world.remove().await.is_err(), "{at}: same failure");
            world.faults.arm(None, None);
            world
        };
        assert!(failed().await.old_code_works().await, "{at}: old code");
        assert!(failed().await.passkey_works().await, "{at}: passkey");
        let world = failed().await;
        assert_eq!(world.new_code().await, Ok(()), "{at}: code, no retry");
    }
    assert!(interrupted > 0, "the faults reached the removal");
}

macro_rules! sweep_shards {
    ($($name:ident = $shard:literal),+ $(,)?) => {$(
        #[tokio::test]
        async fn $name() {
            sweep($shard).await;
        }
    )+};
}
sweep_shards!(
    every_failure_point_recovers_0 = 0,
    every_failure_point_recovers_1 = 1,
    every_failure_point_recovers_2 = 2,
    every_failure_point_recovers_3 = 3,
    every_failure_point_recovers_4 = 4,
    every_failure_point_recovers_5 = 5,
    every_failure_point_recovers_6 = 6,
    every_failure_point_recovers_7 = 7,
);

#[tokio::test]
async fn retrying_a_removal_after_a_failed_key_change_completes_it() {
    let world = World::new().await;
    world.interrupt_removal().await;
    assert_eq!(world.remove().await, Ok(true));
    assert!(world.lost_device_is_out().await);
    assert_eq!(world.new_code().await, Ok(()));
}

/// The code shown is the replacement the finished removal minted, not a second one.
#[tokio::test]
async fn creating_a_code_finishes_an_interrupted_removal() {
    let world = World::new().await;
    world.interrupt_removal().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(s.has_pending_removals());
    let code = s.create_recovery_code().await.unwrap();
    assert!(!s.has_pending_removals());
    assert!(s.passkeys_replaced());
    let live = s
        .list_recovery_methods()
        .await
        .unwrap()
        .into_iter()
        .filter(|m| !m.revoked)
        .count();
    assert_eq!(live, 1);
    drop(s);
    assert!(world.lost_device_is_out().await);
    assert!(!world.old_code_works().await);
    world
        .device("dev-new-code", 45)
        .restore_with_recovery_code(&code)
        .await
        .unwrap();
}

/// A passkey made before the removal is finished would be revoked by it.
#[tokio::test]
async fn creating_a_passkey_finishes_an_interrupted_removal_first() {
    let world = World::new().await;
    world.interrupt_removal().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    s.create_passkey_recovery(&PRF, b"new-credential")
        .await
        .unwrap();
    assert!(!s.has_pending_removals());
    drop(s);
    assert!(world.lost_device_is_out().await);
    world
        .device("dev-new-passkey", 45)
        .restore_with_passkey_prf(b"new-credential", &PRF)
        .await
        .unwrap();
}

/// The app is killed while the epoch write is unanswered.
#[tokio::test]
async fn a_removal_killed_during_the_epoch_write_is_finished() {
    let world = World::new().await;
    world.faults.hang.store(true, Ordering::SeqCst);
    world.faults.arm(None, Some(EPOCH_WRITE));
    // Cancel at the interrupted write itself. A fixed delay can expire
    // before the upload on a busy runner and exercise another failure path.
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::select! {
            result = world.remove() => panic!("removal returned before interruption: {result:?}"),
            _ = world.faults.hanging_call.notified() => {}
        }
    })
    .await
    .expect("the removal reached the epoch write");
    world.faults.arm(None, None);
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(s.has_pending_removals());
    let report = s.finish_pending_removals().await.unwrap().unwrap();
    assert!(report.rekeyed_recovery_code.is_some());
    assert!(s.finish_pending_removals().await.unwrap().is_none());
    drop(s);
    // The killed attempt uploaded a different share. Once the retry
    // commits, a reopened session can discard only that abandoned upload.
    let mut reopened = world.actor.clone().enable().await.unwrap();
    assert_eq!(
        reopened.finish_revoked_recovery_deletions().await.unwrap(),
        1
    );
    assert_eq!(
        reopened.finish_revoked_recovery_deletions().await.unwrap(),
        0
    );
    drop(reopened);
    assert!(world.lost_device_is_out().await);
    world
        .device("dev-retry", 49)
        .restore_with_recovery_code(&report.rekeyed_recovery_code.unwrap())
        .await
        .unwrap();
}

/// A failed attempt to finish keeps the decision for the next one.
#[tokio::test]
async fn failing_to_finish_keeps_the_removal_pending() {
    let world = World::new().await;
    world.interrupt_removal().await;
    world.faults.arm(None, Some(EPOCH_WRITE));
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(s.finish_pending_removals().await.is_err());
    drop(s);
    world.faults.arm(None, None);
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(s.finish_pending_removals().await.unwrap().is_some());
}

/// A healthy second device has joined; the lost device's chat registration is still current.
async fn with_healthy_device() -> (World, SessionDeps) {
    let world = World::before_removal().await;
    let healthy = world.device("dev-healthy", 43);
    healthy
        .clone()
        .restore_with_recovery_code(&world.code)
        .await
        .unwrap();
    drop(world.actor.clone().enable().await.unwrap());
    (world, healthy)
}

#[tokio::test]
async fn another_device_can_finish_the_removal() {
    let (world, healthy) = with_healthy_device().await;
    world.revoke_registration(world.lost_chat_key);
    world.interrupt_removal().await;
    let mut s = healthy.enable().await.unwrap();
    s.revoke_chat_device(world.lost_chat_key).await.unwrap();
    drop(s);
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(s.finish_pending_removals().await.unwrap().is_none());
    drop(s);
    assert!(world.lost_device_is_out().await);
    assert_eq!(world.new_code().await, Ok(()));
}

/// The removal stopped before the mailbox showed it, and the other device cannot see the chat
/// revocation yet, so its key change still carries the lost device along.
#[tokio::test]
async fn a_key_change_by_an_unaware_device_does_not_block_the_removal() {
    let (world, healthy) = with_healthy_device().await;
    world.faults.arm(None, Some(STAMP_WRITE));
    world.remove().await.expect_err("the stamp failed");
    world.faults.arm(None, None);
    let mut s = healthy.enable().await.unwrap();
    s.rotate_epoch().await.unwrap();
    drop(s);
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(s.finish_pending_removals().await.unwrap().is_some());
    drop(s);
    assert!(world.lost_device_is_out().await);
}

/// Other writers win the mailbox once or twice during the removal.
#[tokio::test]
async fn a_removal_absorbs_brief_write_conflicts() {
    for name in [
        STAMP_WRITE,
        "applyWrites create:device",
        "applyWrites create:virtualDevice",
        EPOCH_WRITE,
    ] {
        for count in [1, 2] {
            let world = World::new().await;
            *world.faults.conflicts.lock().unwrap() = (name.to_owned(), count);
            assert_eq!(world.remove().await, Ok(true), "{name} x{count}");
        }
        let world = World::new().await;
        *world.faults.conflicts.lock().unwrap() = (name.to_owned(), 20);
        assert!(world.remove().await.is_err(), "{name}");
        *world.faults.conflicts.lock().unwrap() = (String::new(), 0);
        assert_eq!(world.remove().await, Ok(true), "{name} retry");
    }
}

/// A share that could not be deleted after the key change is deleted later.
#[tokio::test]
async fn a_failed_share_deletion_is_finished_later() {
    let world = World::new().await;
    world.faults.arm(None, Some("ds:deleteRecoveryShare"));
    assert_eq!(world.remove().await, Ok(true));
    world.faults.arm(None, None);
    assert!(!world.old_code_works().await, "the old code is refused");
    // The code and passkey the removal replaced, and the lost device's own first code.
    let mut s = world.actor.clone().enable().await.unwrap();
    assert_eq!(s.finish_revoked_recovery_deletions().await.unwrap(), 3);
    assert_eq!(s.finish_revoked_recovery_deletions().await.unwrap(), 0);
}

const CIRCLE: &str = "interrupted-removal-circle";
const CIRCLE_SPACE: &str = "at://did:plc:stuckrevocation00000000000/space/blue.catbird.circle/1";

/// Creates and records the next key version of the Circle.
async fn new_circle_key(s: &mut LabyrinthSession) -> u64 {
    let plan = s
        .plan_circle_key_wrap(CIRCLE, CIRCLE_SPACE, None, &[], 0)
        .await
        .unwrap();
    s.note_created_key_version(CIRCLE, plan.key_version, "digest")
        .unwrap();
    s.record_circle_key_version(CIRCLE, plan.key_version, "digest")
        .await
        .unwrap();
    plan.key_version
}

async fn owes_circle_key(s: &mut LabyrinthSession, highest: u64) -> bool {
    let view = s.circle_roster(CIRCLE, highest).await.unwrap();
    assert_eq!(view.needs_confirmation, None);
    view.state.unwrap().needs_new_version()
}

/// A world with a Circle whose newest key was made while the removal was unfinished, and the
/// version of that key.
async fn circle_key_made_during_a_removal() -> (World, u64) {
    let world = World::new().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    s.confirm_circle_roster(CIRCLE, CIRCLE_SPACE, &Default::default())
        .await
        .unwrap();
    new_circle_key(&mut s).await;
    drop(s);
    world.interrupt_removal().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    let version = new_circle_key(&mut s).await;
    assert!(!owes_circle_key(&mut s, version).await);
    drop(s);
    (world, version)
}

#[tokio::test]
async fn finishing_a_removal_owes_circles_a_new_key() {
    let (world, version) = circle_key_made_during_a_removal().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(s.finish_pending_removals().await.unwrap().is_some());
    assert!(owes_circle_key(&mut s, version).await);
}

#[tokio::test]
async fn finishing_a_removal_through_a_new_code_owes_circles_a_new_key() {
    let (world, version) = circle_key_made_during_a_removal().await;
    assert_eq!(world.new_code().await, Ok(()));
    let mut s = world.actor.clone().enable().await.unwrap();
    assert!(owes_circle_key(&mut s, version).await);
}

const STORY_SPACE: &str =
    "at:space/did:plc:stuckrevocation00000000000/blue.catbird.circle.encrypted/3kcircle";

async fn confirm_empty_circle(s: &mut LabyrinthSession) {
    let request = crate::ffi::circle_roster_ffi::CircleRosterConfirmRequest {
        circle_id: "3kcircle".into(),
        space_uri: STORY_SPACE.into(),
        approved_dids: vec![],
        rejected_dids: vec![],
        server_member_dids: vec![],
        new_members_see_history: false,
        server_highest_key_version: 0,
    };
    crate::ffi::circle_roster_ffi::confirm_circle_roster_for_session(s, request)
        .await
        .expect("confirm");
}

async fn seal_a_story(s: &mut LabyrinthSession) -> Result<(), String> {
    use crate::ffi::circle_story_ffi as story;
    let request = story::CircleStorySealRequest {
        circle_id: "3kcircle".into(),
        space_uri: STORY_SPACE.into(),
        story_uri: format!("at://{DID}/example.test.story/3kstory000001"),
        created_at: "2026-11-07T12:00:00.000Z".into(),
        expires_at: "2026-11-08T12:00:00.000Z".into(),
        picture: story::CircleStoryPicture {
            cid: "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            key: vec![0xa7; 32],
            iv: vec![0xb8; 12],
            sha256: "11".repeat(32),
            mime_type: "image/jpeg".into(),
            alt: None,
            width: None,
            height: None,
        },
        server_member_dids: vec![],
        server_highest_key_version: 0,
        now_ms: 1_794_052_800_000,
    };
    story::seal_circle_story_for_session(s, request)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The owner's copy of a story would still open on the lost device.
#[tokio::test]
async fn no_story_is_sealed_while_a_device_is_being_removed() {
    let world = World::new().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    confirm_empty_circle(&mut s).await;
    seal_a_story(&mut s).await.expect("seal");
    drop(s);

    world.interrupt_removal().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    let err = seal_a_story(&mut s).await.expect_err("removal unfinished");
    assert!(err.contains("still being removed"), "{err}");
    drop(s);

    assert_eq!(world.remove().await, Ok(true));
    let mut s = world.actor.clone().enable().await.unwrap();
    confirm_empty_circle(&mut s).await;
    seal_a_story(&mut s).await.expect("seal after the removal");
}

/// Readers would refuse a story from an epoch that they can't look up.
#[tokio::test]
async fn no_story_is_sealed_before_the_new_epoch_is_published() {
    let world = World::new().await;
    let mut s = world.actor.clone().enable().await.unwrap();
    confirm_empty_circle(&mut s).await;
    world.faults.arm(None, Some("ds:publishEpochHead"));
    let _ = s.rotate_epoch().await;
    assert!(s.pending_directory_epoch().is_some());
    let err = seal_a_story(&mut s).await.expect_err("not published");
    assert!(err.contains("aren't published yet"), "{err}");

    world.faults.arm(None, None);
    seal_a_story(&mut s).await.expect("seal once published");
}
