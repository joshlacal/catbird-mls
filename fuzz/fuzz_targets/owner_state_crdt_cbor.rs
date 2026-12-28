#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use labyrinth::client::{
    CircleOwnerState, HistoryPolicy, RosterConfirmed, RosterEntry, RosterState,
};
use labyrinth::records::CircleOwnerStateRecord;
use libfuzzer_sys::fuzz_target;

const CIRCLE_ID: &str = "3kcircle-crdt-fuzz";
const SPACE: &str =
    "at:space/did:plc:alice0000000000000000000/blue.catbird.circle.encrypted/3kcircle-crdt-fuzz";
const DIDS: [&str; 4] = [
    "did:plc:bob000000000000000000000",
    "did:plc:carol0000000000000000000",
    "did:plc:dave00000000000000000000",
    "did:plc:eve000000000000000000000",
];
const TIMESTAMPS: [&str; 3] = [
    "1970-01-01T00:00:00.000Z",
    "2026-11-15T10:00:00.000Z",
    "2099-12-31T23:59:59.999Z",
];

/// Small counters make equal sequence numbers, and so ties, likely.
#[derive(Debug)]
struct Entry {
    did: u8,
    approved: bool,
    seq: u8,
    history_from: u8,
    settled: bool,
    at: u8,
}

#[derive(Debug)]
struct State {
    current: u8,
    required: u8,
    seq: u8,
    entries: Vec<Entry>,
    history: Option<(bool, u8)>,
    confirmed: Option<(u8, u8)>,
    at: u8,
}

impl<'a> Arbitrary<'a> for Entry {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            did: u.arbitrary()?,
            approved: u.arbitrary()?,
            seq: u.arbitrary()?,
            history_from: u.arbitrary()?,
            settled: u.arbitrary()?,
            at: u.arbitrary()?,
        })
    }
}

impl<'a> Arbitrary<'a> for State {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            current: u.arbitrary()?,
            required: u.arbitrary()?,
            seq: u.arbitrary()?,
            entries: u.arbitrary()?,
            history: u.arbitrary()?,
            confirmed: u.arbitrary()?,
            at: u.arbitrary()?,
        })
    }
}

fn time(index: u8) -> String {
    TIMESTAMPS[usize::from(index) % TIMESTAMPS.len()].to_owned()
}

impl State {
    fn build(&self) -> CircleOwnerState {
        let mut state = CircleOwnerState::without_roster(CIRCLE_ID, SPACE, &time(self.at));
        state.current_key_version = u64::from(self.current % 8);
        state.required_key_version = u64::from(self.required % 8);
        state.roster_seq = u64::from(self.seq % 8);
        for e in self.entries.iter().take(4) {
            state.roster.insert(
                DIDS[usize::from(e.did) % DIDS.len()].to_owned(),
                RosterEntry {
                    state: if e.approved {
                        RosterState::Approved
                    } else {
                        RosterState::Removed
                    },
                    seq: u64::from(e.seq % 8),
                    history_from: u64::from(e.history_from % 8),
                    settled: e.settled,
                    decided_at: time(e.at),
                },
            );
        }
        state.history_policy = self
            .history
            .map(|(new_members_see_history, seq)| HistoryPolicy {
                new_members_see_history,
                seq: u64::from(seq % 8),
            });
        state.roster_confirmed = self.confirmed.map(|(seq, at)| RosterConfirmed {
            seq: u64::from(seq % 8),
            at: time(at),
        });
        state
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    // 1. Untrusted JSON and DAG-CBOR.
    for state in [
        serde_json::from_slice::<CircleOwnerState>(data).ok(),
        serde_ipld_dagcbor::from_slice::<CircleOwnerState>(data).ok(),
    ]
    .into_iter()
    .flatten()
    {
        if state.validate().is_ok() {
            let _ = state.merge(&state);
        }
    }
    if let Ok(rec) = serde_json::from_slice::<CircleOwnerStateRecord>(data) {
        let _ = rec.check();
    }
    if let Ok(rec) = serde_ipld_dagcbor::from_slice::<CircleOwnerStateRecord>(data) {
        let _ = rec.check();
    }

    // 2. Merge laws over three structured states.
    let Ok((a, b, c)) = <(State, State, State)>::arbitrary(&mut Unstructured::new(data)) else {
        return;
    };
    let (a, b, c) = (a.build(), b.build(), c.build());
    if [&a, &b, &c].iter().any(|s| s.validate().is_err()) {
        return;
    }
    let json = serde_json::to_vec(&a).expect("serialize");
    assert_eq!(
        serde_json::from_slice::<CircleOwnerState>(&json).expect("decode"),
        a
    );

    assert_eq!(a.merge(&a).expect("merge"), a);
    let ab = a.merge(&b).expect("merge");
    assert_eq!(ab, b.merge(&a).expect("merge"));
    let bc = b.merge(&c).expect("merge");
    assert_eq!(ab.merge(&c).expect("merge"), a.merge(&bc).expect("merge"));

    // Merging never approves an account that neither side approves.
    for did in DIDS {
        assert!(!ab.is_approved(did) || a.is_approved(did) || b.is_approved(did));
    }
});
