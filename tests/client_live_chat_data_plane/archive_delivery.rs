//! One unavailable conversation must not hold another room's native archive behind a full page.

use super::*;
use labyrinth::records::{nsid, Batch};
use std::time::Instant;

#[derive(Default)]
struct Pass {
    attempts: [usize; 2],
    refused: [usize; 2],
    spaces: [Option<String>; 2],
    first_b_us: Option<u128>,
    a_failures_before_b: usize,
}

/// The service fixture asks the hook before applying each request. Only refuse Alice's
/// specified room-A collection. Every other write, including B's, reaches the regular host.
fn flush(
    alice: &CatbirdMlsClient,
    ds: &Arc<SharedMockDs>,
    rooms: [&str; 2],
    refuse: Option<&'static str>,
    phase: &str,
) -> (Result<u32, MLSError>, Pass) {
    let started = Instant::now();
    let pass = Arc::new(Mutex::new(Pass::default()));
    let observed = pass.clone();
    let host = Arc::downgrade(ds);
    let rooms = rooms.map(str::to_owned);
    ds.archive_auth
        .set_before_apply_hook(Some(Arc::new(move |account, body| {
            let mut blocked = false;
            if account == ALICE_DID {
                for write in body["writes"].as_array().expect("Space writes") {
                    let Some(collection @ (nsid::MEK | nsid::BATCH)) = write["collection"].as_str()
                    else {
                        continue;
                    };
                    let thread = write["value"]["threadId"].as_str().expect("archive thread");
                    let room = rooms
                        .iter()
                        .position(|cid| cid == thread)
                        .expect("known room");
                    let mut pass = observed.lock().unwrap();
                    if room == 1 && pass.first_b_us.is_none() {
                        pass.first_b_us = Some(started.elapsed().as_micros());
                        pass.a_failures_before_b = pass.refused[0];
                    }
                    pass.spaces[room] = Some(body["space"].as_str().expect("Space URI").to_owned());
                    pass.attempts[room] += 1;
                    if room == 0 && refuse == Some(collection) {
                        pass.refused[room] += 1;
                        blocked = true;
                    }
                }
            }
            host.upgrade()
                .unwrap()
                .archive_auth
                .set_write_outage(blocked);
        })));
    let result = alice.flush_labyrinth_queue();
    let elapsed_us = started.elapsed().as_micros();
    ds.archive_auth.set_before_apply_hook(None);
    ds.archive_auth.set_write_outage(false);
    let pass = Arc::into_inner(pass).unwrap().into_inner().unwrap();
    eprintln!(
        "archive_delivery phase={phase} writes_a={} writes_b={} injected_503_a={} \
         injected_503_b={} first_b_us={:?} elapsed_us={elapsed_us} ok={}",
        pass.attempts[0],
        pass.attempts[1],
        pass.refused[0],
        pass.refused[1],
        pass.first_b_us,
        result.is_ok(),
    );
    (result, pass)
}

fn pending(alice: &CatbirdMlsClient, cid: &str) -> Vec<String> {
    alice
        .list_pending_labyrinth_queue(Some(cid), 200)
        .unwrap()
        .into_iter()
        .map(|row| row.message_id)
        .collect()
}

/// Read what the synthetic server actually committed. Count duplicate IDs, including any
/// republished under a different record key, even when the client returned a global error.
/// A batch also carries the room's control-entry markers (`ctrl-…`); a room that is expected
/// to hold nothing must hold no markers either.
fn committed(ds: &SharedMockDs, space: &str, expected: &[String]) {
    let mut actual = Vec::new();
    for rkey in ds
        .archive_auth
        .space_record_rkeys(space, ALICE_DID, nsid::BATCH)
    {
        let record = ds
            .archive_auth
            .space_record_value(space, ALICE_DID, nsid::BATCH, &rkey)
            .expect("stored batch");
        let batch: Batch = serde_json::from_value(record).expect("typed batch");
        actual.extend(batch.items.into_iter().map(|item| item.message_id));
    }
    actual.sort();
    let mut unique = actual.clone();
    unique.dedup();
    assert_eq!(actual, unique, "nothing is committed twice");
    if !expected.is_empty() {
        actual.retain(|id| !id.starts_with("ctrl-"));
    }
    let mut expected = expected.to_vec();
    expected.sort();
    assert_eq!(actual, expected);
}

#[test]
fn more_than_a_page_of_failed_native_writes_allows_another_room_to_commit_and_resumes_after_reopen()
{
    let tmp = tempfile::tempdir().unwrap();
    let ds = SharedMockDs::new();
    let keys = Arc::new(MemKeyStore::new());
    let device = new_id();
    let open = || live_client(tmp.path(), &ds, "alice", ALICE_DID, &device, &keys);
    let alice = open();
    alice.enroll_device(&oauth_scopes()).unwrap();
    let bob = enrolled(&tmp, &ds, "bob", BOB_DID, &new_id());
    // Oldest queued row first, with conversation ID breaking a clock tie.
    let mut ids = [new_id(), new_id()];
    ids.sort();
    let rooms = ids.each_ref().map(String::as_str);
    let [a, b] = rooms;
    for cid in rooms {
        alice
            .create_group(
                cid,
                DS_DID,
                vec![BOB_DID.to_owned()],
                Some("Archive delivery".into()),
                None,
            )
            .unwrap();
        bob.sync().unwrap();
        alice.sync().unwrap();
        bob.sync().unwrap();
    }

    let page: Vec<String> = (0..120).map(|_| new_id()).collect();
    for id in &page {
        alice.send_message(a, id, "queued in room A").unwrap();
    }
    assert_eq!(pending(&alice, a), page);
    let mut healthy = Vec::new();
    let mut spaces = None;
    for (phase, collection) in [("first_write", nsid::MEK), ("batch_write", nsid::BATCH)] {
        let id = new_id();
        alice.send_message(b, &id, "queued in room B").unwrap();
        healthy.push(id);
        let (result, pass) = flush(&alice, &ds, rooms, Some(collection), phase);
        result.expect_err("the failed room still reports its outage");
        assert!(pass.a_failures_before_b > 0, "A failed before B was tried");
        assert_eq!(pass.refused[1], 0);
        assert_eq!(pending(&alice, a), page, "retain every queued row in order");
        assert!(pending(&alice, b).is_empty());
        let [space_a, space_b] = pass.spaces.map(|space| space.expect("room was attempted"));
        committed(&ds, &space_a, &[]);
        committed(&ds, &space_b, &healthy);
        spaces = Some((space_a, space_b));
    }

    let (space_a, space_b) = spaces.unwrap();
    drop(alice);
    let reopened = open();
    assert_eq!(pending(&reopened, a), page);
    assert!(pending(&reopened, b).is_empty());
    let (result, retry) = flush(&reopened, &ds, rooms, None, "reopened");
    assert_eq!(result.unwrap(), 120);
    assert_eq!(retry.attempts[1], 0, "do not replay B");
    assert!(pending(&reopened, a).is_empty());
    committed(&ds, &space_a, &page);
    committed(&ds, &space_b, &healthy);

    let (result, idle) = flush(&reopened, &ds, rooms, None, "idle");
    assert_eq!(result.unwrap(), 0);
    assert_eq!(idle.attempts, [0, 0]);
}
