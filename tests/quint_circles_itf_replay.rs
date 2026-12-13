//! Step-by-step Quint ITF trace replay for Labyrinth-backed E2EE Circles.
//!
//! Drives real `labyrinth::client::Labyrinth` instances on `MemoryBackend`
//! (Hawk HPKE key wraps, 8-epoch trial decryption, DNDK-GCM + XEdDSA posts,
//! and `CircleOwnerState` CRDT merges) from `specs/mls/traces/labyrinth_circles.itf.json`.

#![cfg(feature = "labyrinth")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use catbird_mls::circles::error::CircleError;
use catbird_mls::circles::keys::{
    circle_key_generate, open_circle_key, wrap_circle_key, CircleKeyParams, CircleKeyRecordBody,
    VerifiedRecipient, BUCKETS, CIRCLE_KEY_TRIAL_EPOCH_WINDOW,
};
use catbird_mls::circles::post::{
    open_post, seal_post, CirclePostHeader, CirclePostPayload, SealedPost,
};
use ed25519_dalek::{Signer as _, SigningKey};
use labyrinth::client::{Backends, CircleOwnerState, Clock, Labyrinth};
use labyrinth::mailbox::{EpochPublic, MailboxKeys};
use labyrinth::records::datetime_from_ms;
use labyrinth::sign::TransportSigner;

struct TestTransport(SigningKey);

impl TransportSigner for TestTransport {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}
use labyrinth::store::MemoryBackend;
use serde_json::{json, Value};

const CIRCLE_ID: &str = "3kcircleid22a";
const SPACE_URI: &str = "at:space/did:plc:owner/blue.catbird.circle.encrypted/3kcircle";
const CREATED_AT: &str = "2026-11-07T12:00:00.000Z";
const ACTORS: [(&str, &str, u8); 4] = [
    ("owner", "did:plc:owner", 1),
    ("alice", "did:plc:alice", 2),
    ("bob", "did:plc:bob", 3),
    ("carol", "did:plc:carol", 4),
];
const MEMBERS: [&str; 3] = ["alice", "bob", "carol"];

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        1_791_000_000_000 + self.0.fetch_add(1, Ordering::Relaxed) * 1_000
    }
}

fn actor_did(actor: &str) -> &'static str {
    ACTORS
        .iter()
        .find_map(|&(name, did, _)| (name == actor).then_some(did))
        .unwrap_or_else(|| panic!("unknown Quint actor {actor}"))
}

// ---------------------------------------------------------------------------
// Compact Quint ITF JSON parser
// ---------------------------------------------------------------------------

fn itf_i64(v: &Value) -> i64 {
    v.get("#bigint")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .or_else(|| v.as_i64())
        .expect("ITF #bigint")
}

fn itf_u64(v: &Value) -> u64 {
    u64::try_from(itf_i64(v)).expect("non-negative ITF #bigint")
}

fn itf_str(v: &Value) -> &str {
    v.as_str().expect("ITF string")
}

fn itf_set(v: &Value) -> &[Value] {
    v.get("#set")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .expect("ITF #set")
}

fn itf_map(v: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    v.get("#map")
        .and_then(Value::as_array)
        .expect("ITF #map")
        .iter()
        .map(|pair| {
            let arr = pair.as_array().expect("ITF #map entry");
            assert_eq!(arr.len(), 2, "ITF #map pair");
            (&arr[0], &arr[1])
        })
}

fn parse_actor_u64_map(v: &Value) -> BTreeMap<String, u64> {
    itf_map(v)
        .map(|(k, val)| (itf_str(k).to_owned(), itf_u64(val)))
        .collect()
}

fn parse_key_wraps(v: &Value) -> BTreeMap<u64, BTreeSet<String>> {
    itf_map(v)
        .map(|(ver, set)| {
            let actors = itf_set(set).iter().map(|a| itf_str(a).to_owned()).collect();
            (itf_u64(ver), actors)
        })
        .collect()
}

fn parse_wrap_epochs(v: &Value) -> BTreeMap<u64, BTreeMap<String, i64>> {
    itf_map(v)
        .map(|(ver, inner)| {
            let epochs = itf_map(inner)
                .map(|(a, ep)| (itf_str(a).to_owned(), itf_i64(ep)))
                .collect();
            (itf_u64(ver), epochs)
        })
        .collect()
}

fn parse_opened_keys(v: &Value) -> BTreeMap<String, BTreeSet<u64>> {
    itf_map(v)
        .map(|(actor, set)| {
            let vers = itf_set(set).iter().map(itf_u64).collect();
            (itf_str(actor).to_owned(), vers)
        })
        .collect()
}

fn parse_owner_snapshot(v: &Value, updated_at: &str) -> CircleOwnerState {
    let mut joined_at_version_by_did = BTreeMap::new();
    for (m, ver_val) in itf_map(&v["joined_at_version"]) {
        let ver = itf_u64(ver_val);
        if ver > 0 {
            joined_at_version_by_did.insert(actor_did(itf_str(m)).to_owned(), ver);
        }
    }
    let tomb_vers = parse_actor_u64_map(&v["acl_tombstone_ver"]);
    let mut pending_ops = BTreeMap::new();
    for (m, tomb_val) in itf_map(&v["acl_tombstone"]) {
        let member = itf_str(m);
        let tomb = itf_str(tomb_val);
        if !tomb.is_empty() {
            let did = actor_did(member);
            pending_ops.insert(CircleOwnerState::acl_tombstone_key(did), tomb.to_owned());
            pending_ops.insert(
                CircleOwnerState::acl_tombstone_ver_key(did),
                tomb_vers[member].to_string(),
            );
        }
    }
    for (m, cleared_val) in itf_map(&v["acl_cleared_ver"]) {
        let cleared = itf_u64(cleared_val);
        if cleared > 0 {
            let did = actor_did(itf_str(m));
            pending_ops.insert(
                CircleOwnerState::acl_cleared_tombstone_key(did),
                cleared.to_string(),
            );
        }
    }
    CircleOwnerState {
        circle_id: CIRCLE_ID.to_owned(),
        space_uri: SPACE_URI.to_owned(),
        current_key_version: itf_u64(&v["current_key_version"]),
        joined_at_version_by_did,
        pending_ops,
        updated_at: updated_at.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Harness helpers
// ---------------------------------------------------------------------------

fn init_actor(
    rt: &tokio::runtime::Runtime,
    net: &MemoryBackend,
    clock: &TestClock,
    did: &str,
    seed: u8,
) -> Labyrinth {
    let transport = TestTransport(SigningKey::from_bytes(&[seed; 32]));
    net.register_chat_device(did, transport.transport_public_key());
    let backends = Backends {
        mailbox: Box::new(net.mailbox(did)),
        threads: Box::new(net.threads(did)),
        directory: Box::new(net.directory()),
        publishers: vec![],
        clock: Box::new(clock.clone()),
    };
    rt.block_on(Labyrinth::initialize(did, Box::new(transport), backends))
        .expect("initialize Labyrinth mailbox")
}

fn wrap_for_version(
    rt: &tokio::runtime::Runtime,
    owner: &mut Labyrinth,
    actor_epochs: &BTreeMap<String, EpochPublic>,
    key: &[u8; 32],
    version: u64,
    recipient_names: &BTreeSet<String>,
    reason: &str,
) -> CircleKeyRecordBody {
    let owner_seq = owner.latest_epoch();
    let owner_keys = rt
        .block_on(owner.mailbox_keys_for(owner_seq))
        .expect("owner mailbox keys");
    let owner_epoch = owner.latest_public().expect("owner latest public");
    assert_eq!(&owner_epoch, &actor_epochs["owner"]);

    let recipients: Vec<VerifiedRecipient> = recipient_names
        .iter()
        .map(|name| VerifiedRecipient {
            did: actor_did(name).to_owned(),
            epoch: actor_epochs[name].clone(),
        })
        .collect();

    let body = wrap_circle_key(
        key,
        &CircleKeyParams {
            circle_id: CIRCLE_ID.to_owned(),
            key_version: version,
            space_uri: SPACE_URI.to_owned(),
            reason: reason.to_owned(),
        },
        actor_did("owner"),
        &owner_keys,
        &owner_epoch,
        &recipients,
        CREATED_AT,
    )
    .expect("wrap_circle_key");
    assert!(
        BUCKETS.contains(&body.recipients.len()),
        "wrapped recipient list len {} must be a padding bucket",
        body.recipients.len()
    );
    body
}

fn recent_keys_and_heads(
    rt: &tokio::runtime::Runtime,
    client: &mut Labyrinth,
) -> (Vec<(u64, MailboxKeys)>, Vec<[u8; 32]>) {
    let recent = rt
        .block_on(client.recent_mailbox_keys(CIRCLE_KEY_TRIAL_EPOCH_WINDOW))
        .expect("recent_mailbox_keys");
    assert!(recent.len() <= CIRCLE_KEY_TRIAL_EPOCH_WINDOW);
    let my_keys = recent.iter().map(|(seq, _, k)| (*seq, k.clone())).collect();
    let my_heads = recent.iter().map(|(_, head, _)| *head).collect();
    (my_keys, my_heads)
}

fn can_trial_decrypt(wrap_epoch: i64, cur_epoch: u64) -> bool {
    let cur = i64::try_from(cur_epoch).expect("cur_epoch fits i64");
    wrap_epoch >= 0
        && wrap_epoch <= cur
        && (cur - wrap_epoch) < CIRCLE_KEY_TRIAL_EPOCH_WINDOW as i64
}

fn assert_owner_state_invariants(
    rt: &tokio::runtime::Runtime,
    owner: &mut Labyrinth,
    state: &Value,
    step_idx: usize,
) {
    let ts = datetime_from_ms(1_791_100_000_000 + step_idx as u64 * 1_000);
    let devs: BTreeMap<String, CircleOwnerState> = itf_map(&state["dev_states"])
        .map(|(k, v)| (itf_str(k).to_owned(), parse_owner_snapshot(v, &ts)))
        .collect();
    let expected = parse_owner_snapshot(&state["merged_owner_state"], &ts);

    let d1 = &devs["d1"];
    let d2 = &devs["d2"];
    let m12 = d1.merge(d2).expect("d1.merge(d2)");
    let m21 = d2.merge(d1).expect("d2.merge(d1)");
    assert_eq!(
        m12, m21,
        "step {step_idx}: CircleOwnerState::merge commutative"
    );
    assert_eq!(
        m12.merge(&m12).expect("idempotent"),
        m12,
        "step {step_idx}: CircleOwnerState::merge idempotent"
    );
    assert_eq!(
        (
            m12.current_key_version,
            &m12.joined_at_version_by_did,
            &m12.pending_ops
        ),
        (
            expected.current_key_version,
            &expected.joined_at_version_by_did,
            &expected.pending_ops
        ),
        "step {step_idx}: Rust CircleOwnerState::merge matches Quint merged_owner_state"
    );
    assert_eq!(
        expected.current_key_version,
        itf_u64(&state["current_key_version"]),
        "step {step_idx}: owner state version matches current_key_version"
    );

    let (persisted, _) = rt
        .block_on(owner.merge_circle_owner_state(&expected))
        .expect("merge_circle_owner_state");
    let (fetched, _) = rt
        .block_on(owner.get_circle_owner_state(CIRCLE_ID))
        .expect("get_circle_owner_state")
        .expect("persisted circleOwnerState");
    assert_eq!(
        fetched, persisted,
        "step {step_idx}: encrypted owner state round-trip"
    );
}

#[test]
fn replay_circles_crypto_itf() {
    let trace_path = std::env::var("LABYRINTH_CIRCLES_ITF").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/labyrinth_circles.itf.json"
        )
        .to_owned()
    });
    let raw = std::fs::read_to_string(&trace_path)
        .unwrap_or_else(|e| panic!("failed to read ITF trace {trace_path}: {e}"));
    let itf: Value = serde_json::from_str(&raw).expect("parse ITF JSON");
    let states = itf["states"].as_array().expect("ITF states array");
    assert!(
        states.len() > 20,
        "expected > 20 states (at least 20 steps), got {}",
        states.len()
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio current_thread runtime");
    let net = MemoryBackend::new();
    let clock = TestClock::default();

    let mut clients: BTreeMap<String, Labyrinth> = ACTORS
        .iter()
        .map(|&(name, did, seed)| (name.to_owned(), init_actor(&rt, &net, &clock, did, seed)))
        .collect();

    let mut actor_history: BTreeMap<String, Vec<(u64, EpochPublic)>> = BTreeMap::new();
    let mut current_epochs: BTreeMap<String, EpochPublic> = BTreeMap::new();
    let mut epoch_by_head: BTreeMap<[u8; 32], EpochPublic> = BTreeMap::new();
    for &(name, _, _) in &ACTORS {
        let ep = clients[name].latest_public().expect("init latest_public");
        assert_eq!(ep.seq, 0);
        epoch_by_head.insert(ep.head, ep.clone());
        current_epochs.insert(name.to_owned(), ep.clone());
        actor_history.insert(name.to_owned(), vec![(0, ep)]);
    }
    let mut owner_verified_heads = vec![current_epochs["owner"].head];

    // State 0 (`init`): mint v1 and verify initial state invariants.
    let s0 = &states[0];
    assert_eq!(itf_str(&s0["last_op"]["kind"]), "init");
    let mut prev_ver = itf_u64(&s0["current_key_version"]);
    assert_eq!(prev_ver, 1);
    let mut prev_wraps = parse_key_wraps(&s0["key_wraps"]);
    let mut circle_keys: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    let mut key_records: BTreeMap<u64, CircleKeyRecordBody> = BTreeMap::new();
    let mut actor_opened: BTreeMap<String, BTreeMap<u64, [u8; 32]>> = ACTORS
        .iter()
        .map(|&(name, _, _)| (name.to_owned(), BTreeMap::new()))
        .collect();

    let k1 = circle_key_generate();
    let r1 = wrap_for_version(
        &rt,
        clients.get_mut("owner").unwrap(),
        &current_epochs,
        &k1,
        1,
        &prev_wraps[&1],
        "created",
    );
    circle_keys.insert(1, k1);
    key_records.insert(1, r1);
    actor_opened.get_mut("owner").unwrap().insert(1, k1);

    let init_opened = parse_opened_keys(&s0["member_opened_keys"]);
    for (name, map) in &actor_opened {
        let have: BTreeSet<u64> = map.keys().copied().collect();
        assert_eq!(have, init_opened[name], "init opened keys for {name}");
    }
    assert_owner_state_invariants(&rt, clients.get_mut("owner").unwrap(), s0, 0);

    let mut sealed_posts: Vec<(u64, String, CirclePostHeader, SealedPost, String)> = Vec::new();

    for (step_idx, state) in states.iter().enumerate().skip(1) {
        let kind = itf_str(&state["last_op"]["kind"]);
        let op_actor = itf_str(&state["last_op"]["actor"]);
        let cur_ver = itf_u64(&state["current_key_version"]);
        let cur_wraps = parse_key_wraps(&state["key_wraps"]);
        let wrap_epochs = parse_wrap_epochs(&state["wrap_recipient_epoch"]);
        let mailbox_epochs = parse_actor_u64_map(&state["mailbox_epoch"]);
        let expected_opened = parse_opened_keys(&state["member_opened_keys"]);
        let removed_at = parse_actor_u64_map(&state["removed_at_version"]);

        match kind {
            "ToggleHistory" | "CompleteAclRemoval" | "SyncOwnerDevices" => {
                assert_owner_state_invariants(
                    &rt,
                    clients.get_mut("owner").unwrap(),
                    state,
                    step_idx,
                );
            }
            "AddMember" | "RemoveMemberStart" | "RotateManual" => {
                if cur_ver > prev_ver {
                    assert_eq!(cur_ver, prev_ver + 1, "step {step_idx}: key_version +1");
                    let key = circle_key_generate();
                    let body = wrap_for_version(
                        &rt,
                        clients.get_mut("owner").unwrap(),
                        &current_epochs,
                        &key,
                        cur_ver,
                        &cur_wraps[&cur_ver],
                        kind,
                    );
                    circle_keys.insert(cur_ver, key);
                    key_records.insert(cur_ver, body);
                    actor_opened.get_mut("owner").unwrap().insert(cur_ver, key);
                } else {
                    // History-visible AddMember: re-wrap every version whose recipient set changed.
                    assert_eq!(
                        kind, "AddMember",
                        "step {step_idx}: only AddMember skips rotation"
                    );
                    for v in 1..=cur_ver {
                        if cur_wraps[&v] != prev_wraps[&v] {
                            let existing = circle_keys[&v];
                            let body = wrap_for_version(
                                &rt,
                                clients.get_mut("owner").unwrap(),
                                &current_epochs,
                                &existing,
                                v,
                                &cur_wraps[&v],
                                "historyRewrap",
                            );
                            key_records.insert(v, body);
                        }
                    }
                }
                assert_owner_state_invariants(
                    &rt,
                    clients.get_mut("owner").unwrap(),
                    state,
                    step_idx,
                );
            }
            "RotateMailboxEpoch" => {
                let client = clients.get_mut(op_actor).unwrap();
                rt.block_on(client.rotate_epoch()).expect("rotate_epoch");
                assert_eq!(
                    client.latest_epoch(),
                    mailbox_epochs[op_actor],
                    "step {step_idx}: mailbox_epoch mismatch for {op_actor}"
                );
                let new_pub = client.latest_public().expect("latest_public");
                assert_eq!(new_pub.seq, mailbox_epochs[op_actor]);
                epoch_by_head.insert(new_pub.head, new_pub.clone());
                current_epochs.insert(op_actor.to_owned(), new_pub.clone());
                actor_history
                    .get_mut(op_actor)
                    .unwrap()
                    .push((new_pub.seq, new_pub.clone()));
                if op_actor == "owner" {
                    owner_verified_heads.push(new_pub.head);
                }
            }
            "RewrapForMailboxEpoch" => {
                assert!(
                    cur_wraps[&cur_ver].contains(op_actor),
                    "step {step_idx}: {op_actor} must be in cur_wraps[{cur_ver}]"
                );
                let existing = circle_keys[&cur_ver];
                let body = wrap_for_version(
                    &rt,
                    clients.get_mut("owner").unwrap(),
                    &current_epochs,
                    &existing,
                    cur_ver,
                    &cur_wraps[&cur_ver],
                    "rewrapMailboxEpoch",
                );
                key_records.insert(cur_ver, body);
            }
            "MemberOpenKeys" => {
                let (my_keys, my_heads) =
                    recent_keys_and_heads(&rt, clients.get_mut(op_actor).unwrap());
                for v in 1..=cur_ver {
                    let res = open_circle_key(
                        &key_records[&v],
                        SPACE_URI,
                        actor_did("owner"),
                        &owner_verified_heads,
                        &my_keys,
                        &my_heads,
                    )
                    .expect("open_circle_key should not fail");
                    let in_wrap = cur_wraps[&v].contains(op_actor);
                    let in_window =
                        can_trial_decrypt(wrap_epochs[&v][op_actor], mailbox_epochs[op_actor]);
                    if in_wrap && in_window {
                        let opened = res.unwrap_or_else(|| {
                            panic!(
                                "step {step_idx}: {op_actor} expected to open v{v} at epoch {}",
                                mailbox_epochs[op_actor]
                            )
                        });
                        assert_eq!(opened.circle_id, CIRCLE_ID);
                        assert_eq!(opened.key_version, v);
                        assert_eq!(opened.key, circle_keys[&v]);
                        actor_opened
                            .get_mut(op_actor)
                            .unwrap()
                            .insert(v, opened.key);
                    } else {
                        assert!(
                            res.is_none(),
                            "step {step_idx}: {op_actor} must NOT open v{v} (in_wrap={in_wrap}, in_window={in_window})"
                        );
                    }
                }
                let actual_vers: BTreeSet<u64> = actor_opened[op_actor].keys().copied().collect();
                assert_eq!(
                    actual_vers, expected_opened[op_actor],
                    "step {step_idx}: opened keys for {op_actor}"
                );
            }
            "PublishPost" => {
                let author_key = actor_opened[op_actor][&cur_ver];
                let author_client = clients.get_mut(op_actor).unwrap();
                let author_seq = author_client.latest_epoch();
                let author_mailbox_keys = rt
                    .block_on(author_client.mailbox_keys_for(author_seq))
                    .expect("author mailbox keys");
                let author_epoch = author_client.latest_public().expect("author epoch");

                let post_num = sealed_posts.len() + 1;
                let text = format!("circle post #{post_num} at v{cur_ver} by {op_actor}");
                let created_at = datetime_from_ms(1_791_200_000_000 + post_num as u64 * 1_000);
                let header = CirclePostHeader {
                    circle_id: CIRCLE_ID.to_owned(),
                    key_version: cur_ver,
                    post_uri: format!(
                        "at://{}/blue.catbird.circle.post/3kpost{:06}",
                        actor_did(op_actor),
                        post_num
                    ),
                    author_did: actor_did(op_actor).to_owned(),
                    created_at: created_at.clone(),
                };
                let payload = CirclePostPayload {
                    post: json!({
                        "$type": "app.bsky.feed.post",
                        "text": text,
                        "createdAt": created_at,
                    }),
                    media: vec![],
                    created_at,
                };
                let sealed = seal_post(
                    &payload,
                    &header,
                    &author_key,
                    &author_mailbox_keys,
                    author_epoch.head,
                )
                .expect("seal_post");
                assert_eq!(sealed.author_epoch_head, author_epoch.head);

                // Every actor holding `cur_ver` in Quint's `member_opened_keys` opens the post.
                for (reader, reader_vers) in &expected_opened {
                    if reader_vers.contains(&cur_ver) {
                        let opened = open_post(
                            &sealed,
                            &header,
                            &actor_opened[reader][&cur_ver],
                            &author_epoch.keys.sig,
                        )
                        .unwrap_or_else(|e| {
                            panic!("step {step_idx}: {reader} failed to open post: {e}")
                        });
                        assert_eq!(opened.post["text"], json!(text));
                    }
                }

                // Every currently-removed member cannot open the key record OR the post.
                for &m in &MEMBERS {
                    let rem_v = removed_at[m];
                    if rem_v > 0 && cur_ver >= rem_v {
                        let (m_keys, m_heads) =
                            recent_keys_and_heads(&rt, clients.get_mut(m).unwrap());
                        let unwrapped = open_circle_key(
                            &key_records[&cur_ver],
                            SPACE_URI,
                            actor_did("owner"),
                            &owner_verified_heads,
                            &m_keys,
                            &m_heads,
                        )
                        .expect("open_circle_key");
                        assert!(
                            unwrapped.is_none(),
                            "step {step_idx}: removed {m} must not open key v{cur_ver}"
                        );
                        for (&old_v, old_key) in &actor_opened[m] {
                            let err = open_post(&sealed, &header, old_key, &author_epoch.keys.sig)
                                .expect_err("removed member must fail to open post with old key");
                            assert!(
                                matches!(err, CircleError::Crypto(_)),
                                "step {step_idx}: expected Crypto error using v{old_v}, got {err:?}"
                            );
                        }
                    }
                }

                sealed_posts.push((cur_ver, op_actor.to_owned(), header, sealed, text));
            }
            other => panic!("unexpected Quint last_op.kind: {other}"),
        }

        prev_ver = cur_ver;
        prev_wraps = cur_wraps;
    }

    // Final end-of-trace verification across all posts, key exclusions, and actor histories.
    let final_state = states.last().unwrap();
    let final_posts = final_state["posts"].as_array().expect("final posts");
    assert_eq!(sealed_posts.len(), final_posts.len());
    assert!(
        !sealed_posts.is_empty(),
        "trace must publish at least one post"
    );
    let final_removed = parse_actor_u64_map(&final_state["removed_at_version"]);
    let final_opened = parse_opened_keys(&final_state["member_opened_keys"]);

    for (name, map) in &actor_opened {
        let have: BTreeSet<u64> = map.keys().copied().collect();
        assert_eq!(have, final_opened[name], "final opened keys for {name}");
    }
    for (name, hist) in &actor_history {
        assert_eq!(
            hist.last().unwrap().0,
            clients[name].latest_epoch(),
            "final epoch history tail matches client for {name}"
        );
    }

    for (i, (ver, author, header, sealed, expected_text)) in sealed_posts.iter().enumerate() {
        assert_eq!(*ver, itf_u64(&final_posts[i]["version"]));
        assert_eq!(author, itf_str(&final_posts[i]["author"]));
        let author_sig = &epoch_by_head[&sealed.author_epoch_head].keys.sig;
        let payload =
            open_post(sealed, header, &circle_keys[ver], author_sig).expect("verify final post");
        assert_eq!(payload.post["text"], json!(expected_text));

        for &m in &MEMBERS {
            let rem_v = final_removed[m];
            if rem_v > 0 && *ver >= rem_v {
                for old_key in actor_opened[m].values() {
                    assert!(matches!(
                        open_post(sealed, header, old_key, author_sig),
                        Err(CircleError::Crypto(_))
                    ));
                }
            }
        }
    }
}

#[test]
fn replay_crypto_rejects_untrusted_owner_head_and_wrong_key() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio current_thread runtime");
    let net = MemoryBackend::new();
    let clock = TestClock::default();

    let mut owner = init_actor(&rt, &net, &clock, "did:plc:owner", 11);
    let mut alice = init_actor(&rt, &net, &clock, "did:plc:alice", 12);

    let owner_epoch = owner.latest_public().expect("owner epoch");
    let owner_keys = rt
        .block_on(owner.mailbox_keys_for(owner_epoch.seq))
        .expect("owner keys");
    let alice_epoch = alice.latest_public().expect("alice epoch");

    let k1 = circle_key_generate();
    let body_v1 = wrap_circle_key(
        &k1,
        &CircleKeyParams {
            circle_id: CIRCLE_ID.to_owned(),
            key_version: 1,
            space_uri: SPACE_URI.to_owned(),
            reason: "created".to_owned(),
        },
        "did:plc:owner",
        &owner_keys,
        &owner_epoch,
        &[
            VerifiedRecipient {
                did: "did:plc:owner".to_owned(),
                epoch: owner_epoch.clone(),
            },
            VerifiedRecipient {
                did: "did:plc:alice".to_owned(),
                epoch: alice_epoch,
            },
        ],
        CREATED_AT,
    )
    .expect("wrap v1");

    let (alice_keys, alice_heads) = recent_keys_and_heads(&rt, &mut alice);
    // Reject unverified / forged owner epoch head list.
    let untrusted = open_circle_key(
        &body_v1,
        SPACE_URI,
        "did:plc:owner",
        &[[0xAA; 32]],
        &alice_keys,
        &alice_heads,
    );
    assert!(
        matches!(untrusted, Err(CircleError::UntrustedSender { .. })),
        "expected UntrustedSender, got {untrusted:?}"
    );

    // Confirm real verified head succeeds, then verify old v1 key fails on v2 post.
    let opened = open_circle_key(
        &body_v1,
        SPACE_URI,
        "did:plc:owner",
        &[owner_epoch.head],
        &alice_keys,
        &alice_heads,
    )
    .expect("open_circle_key")
    .expect("alice opens v1");
    assert_eq!(opened.key, k1);

    let k2 = circle_key_generate();
    let header_v2 = CirclePostHeader {
        circle_id: CIRCLE_ID.to_owned(),
        key_version: 2,
        post_uri: "at://did:plc:owner/blue.catbird.circle.post/3kpost000099".to_owned(),
        author_did: "did:plc:owner".to_owned(),
        created_at: CREATED_AT.to_owned(),
    };
    let payload_v2 = CirclePostPayload {
        post: json!({
            "$type": "app.bsky.feed.post",
            "text": "post after alice removed",
            "createdAt": CREATED_AT,
        }),
        media: vec![],
        created_at: CREATED_AT.to_owned(),
    };
    let sealed_v2 = seal_post(&payload_v2, &header_v2, &k2, &owner_keys, owner_epoch.head)
        .expect("seal v2 post");

    let wrong_key = open_post(&sealed_v2, &header_v2, &opened.key, &owner_epoch.keys.sig);
    assert!(
        matches!(wrong_key, Err(CircleError::Crypto(_))),
        "expected Crypto error with stale v1 key on v2 post, got {wrong_key:?}"
    );
}
