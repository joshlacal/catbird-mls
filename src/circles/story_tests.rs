use super::*;
use ed25519_dalek::Signer as _;
use labyrinth::sign::TransportSigner;

const OWNER: &str = "did:plc:owner";
const ALICE: &str = "did:plc:alice";
const SPACE: &str = "at:space/did:plc:owner/blue.catbird.circle.encrypted/3kcircle";
const START: &str = "2026-12-24T12:00:00.000Z";
const END: &str = "2026-12-25T12:00:00.000Z";

struct TestTransport(ed25519_dalek::SigningKey);

impl TransportSigner for TestTransport {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    random(&mut out).expect("rng");
    out
}

/// One account with a first mailbox epoch.
struct Account {
    did: &'static str,
    root: [u8; 32],
    epoch: EpochPublic,
}

impl Account {
    fn new(did: &'static str) -> Self {
        let root = random32();
        let transport = TestTransport(ed25519_dalek::SigningKey::from_bytes(&random32()));
        let keys = MailboxKeys::derive(&root, 0);
        let epoch = EpochPublic::sign(did, 0, &keys, random32(), None, None, &transport)
            .expect("sign epoch");
        Self { did, root, epoch }
    }

    fn keys(&self) -> MailboxKeys {
        MailboxKeys::derive(&self.root, 0)
    }

    fn recipient(&self) -> VerifiedRecipient {
        VerifiedRecipient {
            did: self.did.into(),
            epoch: self.epoch.clone(),
        }
    }
}

fn header() -> StoryHeader {
    StoryHeader {
        circle_id: "3kcircleid22a".into(),
        space_uri: SPACE.into(),
        story_uri: "at://did:plc:owner/example.test.story/3kstory2222aa".into(),
        author_did: OWNER.into(),
        created_at: START.into(),
        expires_at: END.into(),
    }
}

fn payload() -> StoryPayload {
    StoryPayload {
        picture: CircleMediaKey {
            cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".into(),
            key: vec![0x42; 32],
            iv: vec![0x24; 12],
            sha256: "ab".repeat(32),
            mime_type: "image/jpeg".into(),
            alt: Some("a catbird in the snow".into()),
            width: Some(1080),
            height: Some(1920),
        },
    }
}

fn at(datetime: &str) -> u64 {
    milliseconds(datetime).expect("datetime")
}

/// An owner, one member and a story for both of them.
struct Scene {
    owner: Account,
    alice: Account,
    header: StoryHeader,
    sealed: SealedStory,
    half: ServiceHalf,
}

impl Scene {
    fn new() -> Self {
        Self::with_header(header()).expect("seal")
    }

    fn with_header(header: StoryHeader) -> Result<Self, CircleError> {
        let (owner, alice) = (Account::new(OWNER), Account::new(ALICE));
        let (sealed, half) = seal_story(
            &payload(),
            &header,
            &owner.keys(),
            &owner.epoch,
            &[owner.recipient(), alice.recipient()],
        )?;
        Ok(Self {
            owner,
            alice,
            header,
            sealed,
            half,
        })
    }

    fn open_as(&self, reader: &Account, now: u64) -> Result<Option<StoryPayload>, CircleError> {
        self.open(&self.sealed, &self.header, &self.half, reader, now)
    }

    fn open(
        &self,
        sealed: &SealedStory,
        header: &StoryHeader,
        half: &ServiceHalf,
        reader: &Account,
        now: u64,
    ) -> Result<Option<StoryPayload>, CircleError> {
        open_story(
            sealed,
            header,
            half,
            &StoryReader {
                owner_current_head: &self.owner.epoch.head,
                my_keys: &[(0, reader.keys())],
                my_heads: &[reader.epoch.head],
            },
            now,
        )
    }

    /// Signs changed content as the real owner would.
    fn sign_again(&mut self) {
        self.sealed.sig = self.signature_by(&self.owner);
    }

    fn sign_as(&mut self, signer: &Account) {
        self.sealed.sig = self.signature_by(signer);
    }

    fn signature_by(&self, signer: &Account) -> [u8; 64] {
        let context = story_context(&self.header, &self.owner.epoch.head);
        signer
            .keys()
            .sig_secret
            .sign(&signature_message(
                &context,
                &self.sealed.service_half_commitment,
                &self.sealed.recipients,
                &self.sealed.ciphertext,
            ))
            .expect("sign")
    }
}

#[test]
fn every_approved_member_opens_the_story() {
    let scene = Scene::new();
    let now = at(START) + 1000;
    assert_eq!(scene.open_as(&scene.owner, now), Ok(Some(payload())));
    assert_eq!(scene.open_as(&scene.alice, now), Ok(Some(payload())));
    // Eight entries for two members: the list doesn't show the real number.
    assert_eq!(scene.sealed.recipients.len(), 8);
}

#[test]
fn someone_who_was_not_approved_sees_nothing() {
    let scene = Scene::new();
    let mallory = Account::new("did:plc:mallory");
    assert_eq!(scene.open_as(&mallory, at(START)), Ok(None));
}

#[test]
fn a_story_ends_on_time() {
    let scene = Scene::new();
    let end = at(END);
    assert_eq!(end - at(START), MAX_LIFETIME_MS);
    assert_eq!(scene.open_as(&scene.alice, end - 1), Ok(Some(payload())));
    for late in [end, end + 1, u64::MAX] {
        assert_eq!(
            scene.open_as(&scene.alice, late),
            Err(CircleError::StoryExpired)
        );
        assert_eq!(
            verify_story(&scene.sealed, &scene.header, &scene.owner.epoch.head, late),
            Err(CircleError::StoryExpired)
        );
    }
}

/// What an attacker holds after the service half is destroyed: the record, the
/// wrap list, every mailbox key, and a clock of their own.
#[test]
fn the_member_half_alone_opens_nothing() {
    let scene = Scene::new();
    let now = at(START) + 1000;
    for guess in [[0u8; 32], scene.sealed.service_half_commitment, random32()] {
        assert_eq!(
            scene.open(
                &scene.sealed,
                &scene.header,
                &ServiceHalf::from_bytes(guess),
                &scene.alice,
                now
            ),
            Err(CircleError::WrongServiceHalf)
        );
    }

    // Without the commitment check in the way, the key is still wrong.
    let context = story_context(&scene.header, &scene.owner.epoch.head);
    let commitment = scene.sealed.service_half_commitment;
    let member_half = open_from_recipients(
        &scene.sealed.recipients,
        &scene.sealed.author_epoch,
        &[(0, scene.alice.keys())],
        &[scene.alice.epoch.head],
        |head| wrap_aad(&context, &commitment, head),
    )
    .expect("open")
    .expect("member half");
    for guess in [[0u8; 32], *member_half, random32()] {
        let key = derive_story_key(&context, &member_half, &ServiceHalf(guess));
        assert!(decrypt_suite(
            Suite::DndkGcm,
            &key,
            &payload_aad(&context, &commitment),
            &scene.sealed.ciphertext
        )
        .is_err());
    }
}

/// What the service holds while a story runs: the record and its own half.
#[test]
fn the_service_half_alone_opens_nothing() {
    let scene = Scene::new();
    let context = story_context(&scene.header, &scene.owner.epoch.head);
    let commitment = scene.sealed.service_half_commitment;
    for guess in [[0u8; 32], scene.half.0, random32()] {
        let key = derive_story_key(&context, &guess, &scene.half);
        assert!(decrypt_suite(
            Suite::DndkGcm,
            &key,
            &payload_aad(&context, &commitment),
            &scene.sealed.ciphertext
        )
        .is_err());
    }
}

#[test]
fn halves_and_keys_are_new_for_every_story() {
    let (first, second) = (Scene::new(), Scene::new());
    assert_ne!(first.half.0, second.half.0);
    assert_ne!(
        first.sealed.service_half_commitment,
        second.sealed.service_half_commitment
    );
    // The half of one story is refused for another.
    assert_eq!(
        second.open(
            &second.sealed,
            &second.header,
            &first.half,
            &second.alice,
            at(START)
        ),
        Err(CircleError::WrongServiceHalf)
    );
}

#[test]
fn the_service_can_check_a_half_before_it_accepts_it() {
    let scene = Scene::new();
    let head = &scene.owner.epoch.head;
    let accept = |sealed: &SealedStory, half: &ServiceHalf, now: u64| {
        accept_service_half(sealed, &scene.header, half, head, now)
    };
    // The answer is when the half must be destroyed.
    assert_eq!(accept(&scene.sealed, &scene.half, at(START)), Ok(at(END)));
    assert_eq!(
        accept(&scene.sealed, &ServiceHalf(random32()), at(START)),
        Err(CircleError::WrongServiceHalf)
    );
    assert_eq!(
        accept(&scene.sealed, &scene.half, at(END)),
        Err(CircleError::StoryExpired)
    );

    // A half that matches isn't enough. The owner must have signed the story.
    let mut unsigned = scene.sealed.clone();
    unsigned.sig = [0; 64];
    assert_eq!(
        accept(&unsigned, &scene.half, at(START)),
        Err(CircleError::BadSignature)
    );
    assert!(matches!(
        accept_service_half(
            &scene.sealed,
            &scene.header,
            &scene.half,
            &scene.alice.epoch.head,
            at(START)
        ),
        Err(CircleError::UntrustedSender { .. })
    ));
}

/// A thief with a retired mailbox key can't post as the owner.
#[test]
fn only_the_owners_current_epoch_counts() {
    let mut scene = Scene::new();
    assert!(scene.open_as(&scene.alice, at(START)).is_ok());
    scene.owner = Account::new(OWNER);
    assert!(matches!(
        scene.open_as(&scene.alice, at(START)),
        Err(CircleError::UntrustedSender { .. })
    ));
}

/// The header isn't trusted because it's readable. Changing any part of it
/// breaks the owner's signature.
#[test]
fn every_header_field_is_signed() {
    let scene = Scene::new();
    let changes: [(&str, fn(&mut StoryHeader)); 5] = [
        ("circle", |h| h.circle_id = "3kothercircle".into()),
        ("space", |h| {
            h.space_uri = "at:space/did:plc:owner/blue.catbird.circle.encrypted/3kother".into();
        }),
        ("uri", |h| {
            h.story_uri = "at://did:plc:owner/example.test.story/3kother".into()
        }),
        ("start", |h| {
            h.created_at = "2026-12-24T12:00:01.000Z".into()
        }),
        ("end", |h| h.expires_at = "2026-12-25T11:59:59.000Z".into()),
    ];
    for (name, change) in changes {
        let mut header = scene.header.clone();
        change(&mut header);
        assert_eq!(
            scene.open(
                &scene.sealed,
                &header,
                &scene.half,
                &scene.alice,
                at(START) + 2000
            ),
            Err(CircleError::BadSignature),
            "{name}"
        );
    }
}

#[test]
fn changed_sealed_content_is_refused() {
    let scene = Scene::new();
    let now = at(START);
    let open =
        |sealed: &SealedStory| scene.open(sealed, &scene.header, &scene.half, &scene.alice, now);

    let mut changed = scene.sealed.clone();
    let middle = changed.ciphertext.len() / 2;
    changed.ciphertext[middle] ^= 1;
    assert_eq!(open(&changed), Err(CircleError::BadSignature));

    let mut changed = scene.sealed.clone();
    changed.recipients.swap(0, 1);
    assert_eq!(open(&changed), Err(CircleError::BadSignature));

    let mut changed = scene.sealed.clone();
    changed.recipients.truncate(1);
    assert!(matches!(open(&changed), Err(CircleError::Malformed(_))));

    let mut changed = scene.sealed.clone();
    changed.recipients[3][500] ^= 1;
    assert_eq!(open(&changed), Err(CircleError::BadSignature));

    let mut changed = scene.sealed.clone();
    changed.service_half_commitment[0] ^= 1;
    assert_eq!(open(&changed), Err(CircleError::BadSignature));

    let mut changed = scene.sealed.clone();
    changed.sig[10] ^= 1;
    assert_eq!(open(&changed), Err(CircleError::BadSignature));

    // Parts of two honest stories don't combine into a third.
    let (other, _) = seal_story(
        &payload(),
        &scene.header,
        &scene.owner.keys(),
        &scene.owner.epoch,
        &[scene.owner.recipient(), scene.alice.recipient()],
    )
    .expect("seal");
    let mut mixed = scene.sealed.clone();
    mixed.ciphertext = other.ciphertext;
    assert_eq!(open(&mixed), Err(CircleError::BadSignature));
}

/// Moving bytes from one wrap to its neighbor must not give the same list hash.
#[test]
fn field_framing_is_unambiguous() {
    let hash = |label: &'static [u8], fields: &[&'static [u8]]| {
        let hash = hash_fields(label, fields.iter().copied());
        let framed: [u8; 32] = Sha256::digest(frame_fields(label, fields)).into();
        assert_eq!(hash, framed);
        hash
    };
    assert_ne!(hash(b"l", &[b"ab", b"c"]), hash(b"l", &[b"a", b"bc"]));
    assert_ne!(hash(b"l", &[b"a"]), hash(b"l", &[b"a", b""]));
    assert_ne!(hash(b"la", &[]), hash(b"l", &[b"a"]));
}

#[test]
fn only_the_circle_owner_can_be_the_author() {
    let mut foreign = header();
    foreign.space_uri = "at:space/did:plc:someone/blue.catbird.circle.encrypted/3kcircle".into();
    assert!(matches!(
        Scene::with_header(foreign),
        Err(CircleError::UntrustedSender { .. })
    ));

    // Another account's story in the owner's Circle.
    let mut foreign = header();
    foreign.author_did = ALICE.into();
    foreign.story_uri = "at://did:plc:alice/example.test.story/3kstory".into();
    assert!(matches!(
        Scene::with_header(foreign),
        Err(CircleError::UntrustedSender { .. })
    ));

    // A second epoch under the owner's name that the directory doesn't know.
    let scene = Scene::new();
    let minted = Account::new(OWNER);
    let (sealed, half) = seal_story(
        &payload(),
        &scene.header,
        &minted.keys(),
        &minted.epoch,
        &[minted.recipient(), scene.alice.recipient()],
    )
    .expect("seal");
    assert!(matches!(
        scene.open(&sealed, &scene.header, &half, &scene.alice, at(START)),
        Err(CircleError::UntrustedSender { .. })
    ));
}

#[test]
fn a_story_needs_the_owner_and_no_duplicates_in_its_list() {
    let (owner, alice) = (Account::new(OWNER), Account::new(ALICE));
    let seal = |recipients: &[VerifiedRecipient]| {
        seal_story(
            &payload(),
            &header(),
            &owner.keys(),
            &owner.epoch,
            recipients,
        )
        .map(|_| ())
    };
    assert!(seal(&[owner.recipient(), alice.recipient()]).is_ok());
    assert!(matches!(
        seal(&[alice.recipient()]),
        Err(CircleError::Malformed(_))
    ));
    assert!(matches!(
        seal(&[owner.recipient(), alice.recipient(), alice.recipient()]),
        Err(CircleError::Malformed(_))
    ));
}

/// The head is public, so a forger can put it next to their own keys.
#[test]
fn the_owners_head_with_foreign_keys_is_refused() {
    let forger = Account::new("did:plc:mallory");
    let changes: [fn(&mut EpochPublic, &EpochPublic); 2] = [
        |epoch, foreign| epoch.keys.sig = foreign.keys.sig,
        |epoch, foreign| epoch.keys = foreign.keys.clone(),
    ];
    for change in changes {
        let mut scene = Scene::new();
        change(&mut scene.sealed.author_epoch, &forger.epoch);
        assert_eq!(scene.sealed.author_epoch.head, scene.owner.epoch.head);
        scene.sign_as(&forger);
        assert!(matches!(
            scene.open_as(&scene.alice, at(START)),
            Err(CircleError::UntrustedSender { .. })
        ));
    }

    // A foreign wrapping key, still signed by the owner.
    let mut scene = Scene::new();
    scene.sealed.author_epoch.keys.auth = forger.epoch.keys.auth;
    scene.sign_again();
    assert!(matches!(
        scene.open_as(&scene.alice, at(START)),
        Err(CircleError::UntrustedSender { .. })
    ));
}

/// Signing keys from another epoch would make a story that nobody accepts.
#[test]
fn the_owners_keys_must_fit_the_epoch() {
    let owner = Account::new(OWNER);
    let mut keys = owner.keys();
    keys.sig_public = Account::new(OWNER).keys().sig_public;
    let sealed = seal_story(
        &payload(),
        &header(),
        &keys,
        &owner.epoch,
        &[owner.recipient()],
    );
    assert!(matches!(sealed, Err(CircleError::Malformed(_))));
}

#[test]
fn a_story_lasts_at_most_a_day() {
    for (start, end) in [
        (START, "2026-12-25T12:00:00.001Z"),
        (START, "2027-12-24T12:00:00.000Z"),
        (START, START),
        (END, START),
        ("soon", END),
        (START, "never"),
        // One moment has one spelling, and it must exist.
        (START, "2026-12-25T12:00:00Z"),
        (START, "2026-12-25T07:00:00.000-05:00"),
        (START, "2026-12-25T12:00:00.0009Z"),
        (START, "2026-12-25t12:00:00.000z"),
        ("2027-02-30T12:00:00.000Z", "2027-03-03T11:00:00.000Z"),
        ("2026-12-24T12:00:60.000Z", END),
    ] {
        let mut header = header();
        header.created_at = start.into();
        header.expires_at = end.into();
        assert!(
            matches!(Scene::with_header(header), Err(CircleError::Malformed(_))),
            "{start} to {end}"
        );
    }
}

/// Dating a story ahead gains no more than the allowed clock difference.
#[test]
fn a_story_from_the_future_is_refused() {
    assert_eq!(MAX_CLOCK_SKEW_MS, 300_000);
    let scene = Scene::new();
    let start = at(START);
    assert_eq!(
        scene.open_as(&scene.alice, start - MAX_CLOCK_SKEW_MS),
        Ok(Some(payload()))
    );
    assert!(matches!(
        scene.open_as(&scene.alice, start - MAX_CLOCK_SKEW_MS - 1),
        Err(CircleError::Malformed(_))
    ));
}

#[test]
fn a_story_uri_names_one_record_in_the_authors_repo() {
    for uri in [
        "at://did:plc:alice/example.test.story/3kstory",
        "at://did:plc:ownerx/example.test.story/3kstory",
        "at://did:plc:owner/example.test.story",
        "at://did:plc:owner/example.test.story/",
        "at://did:plc:owner//3kstory",
        "at://did:plc:owner/example.test.story/3kstory/more",
        "at://did:plc:owner/example.test.story/..",
        "at://did:plc:owner/example.test.story/3k story",
        "at://did:plc:owner/example.test.story/3kstory?x=1",
        "at://did:plc:owner/../3kstory",
        "at://did:plc:owner/story/3kstory",
        "https://did:plc:owner/example.test.story/3kstory",
        "",
    ] {
        let mut header = header();
        header.story_uri = uri.into();
        assert!(
            matches!(Scene::with_header(header), Err(CircleError::Malformed(_))),
            "{uri}"
        );
    }
}

#[test]
fn a_story_belongs_to_a_circle() {
    for (circle, space) in [
        ("", SPACE),
        (
            "c",
            "at:space/did:plc:owner/blue.catbird.partridge.mailbox/self",
        ),
        // The two older spellings that Circle keys still accept.
        (
            "c",
            "at://did:plc:owner/space/blue.catbird.circle.encrypted/3kcircle",
        ),
        ("c", "at://did:plc:owner/blue.catbird.circle.encrypted/3k"),
        ("c", ""),
    ] {
        let mut header = header();
        header.circle_id = circle.into();
        header.space_uri = space.into();
        assert!(
            matches!(Scene::with_header(header), Err(CircleError::Malformed(_))),
            "{circle} {space}"
        );
    }

    let sized = |length: usize| {
        let mut header = header();
        header.circle_id = "c".repeat(length);
        Scene::with_header(header).map(|_| ())
    };
    assert_eq!(sized(MAX_CIRCLE_ID), Ok(()));
    assert!(matches!(
        sized(MAX_CIRCLE_ID + 1),
        Err(CircleError::Malformed(_))
    ));
}

/// Sizes are checked before the signature, so junk costs next to nothing.
#[test]
fn junk_is_refused_before_any_hashing() {
    let scene = Scene::new();
    let changes: [fn(&mut SealedStory); 7] = [
        |s| s.recipients.clear(),
        |s| drop(s.recipients.pop()),
        |s| s.recipients[7].push(0),
        |s| s.recipients[0].truncate(WRAP_LEN - 1),
        |s| s.ciphertext.clear(),
        |s| s.ciphertext[0] = 0x01, // retired v1.0 suite byte
        |s| s.ciphertext.resize(MAX_CIPHERTEXT + 1, 0),
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut sealed = scene.sealed.clone();
        change(&mut sealed);
        assert!(
            matches!(
                verify_story(&sealed, &scene.header, &scene.owner.epoch.head, at(START)),
                Err(CircleError::Malformed(_))
            ),
            "{index}"
        );
    }
    // The same goes for a story that isn't even from the owner.
    let mut sealed = scene.sealed.clone();
    sealed.recipients.clear();
    assert!(matches!(
        verify_story(&sealed, &scene.header, &random32(), at(START)),
        Err(CircleError::Malformed(_))
    ));
    // The largest allowed size gets as far as the signature.
    let mut sealed = scene.sealed.clone();
    sealed.ciphertext.resize(MAX_CIPHERTEXT, 0);
    assert_eq!(
        verify_story(&sealed, &scene.header, &scene.owner.epoch.head, at(START)),
        Err(CircleError::BadSignature)
    );
}

/// The signature already covers these. The wraps and the payload must not
/// open out of place even without it.
#[test]
fn wraps_and_payload_are_bound_to_their_story() {
    let scene = Scene::new();
    let context = story_context(&scene.header, &scene.owner.epoch.head);
    let commitment = scene.sealed.service_half_commitment;
    let member_half = |context: &[u8; 32], commitment: &[u8; 32]| {
        open_from_recipients(
            &scene.sealed.recipients,
            &scene.sealed.author_epoch,
            &[(0, scene.alice.keys())],
            &[scene.alice.epoch.head],
            |head| wrap_aad(context, commitment, head),
        )
        .expect("open")
    };
    let half = member_half(&context, &commitment).expect("member half");
    assert!(member_half(&[1; 32], &commitment).is_none());
    assert!(member_half(&context, &[1; 32]).is_none());

    let key = derive_story_key(&context, &half, &scene.half);
    let opens =
        |aad: &[u8]| decrypt_suite(Suite::DndkGcm, &key, aad, &scene.sealed.ciphertext).is_ok();
    assert!(opens(&payload_aad(&context, &commitment)));
    assert!(!opens(&payload_aad(&[1; 32], &commitment)));
    assert!(!opens(&payload_aad(&context, &[1; 32])));
}

/// These checks matter only for an owner whose own client misbehaves, because
/// the content carries a valid signature.
#[test]
fn signed_but_broken_content_is_refused() {
    let now = at(START);

    let mut scene = Scene::new();
    scene.sealed.recipients.pop();
    scene.sign_again();
    assert!(matches!(
        scene.open_as(&scene.alice, now),
        Err(CircleError::Malformed(_))
    ));

    let mut scene = Scene::new();
    scene.sealed.ciphertext[0] = 0x01; // retired v1.0 suite byte
    scene.sign_again();
    assert!(matches!(
        scene.open_as(&scene.alice, now),
        Err(CircleError::Malformed(_))
    ));

    let mut scene = Scene::new();
    scene.sealed.ciphertext = vec![Suite::DndkGcm as u8; MAX_CIPHERTEXT + 1];
    scene.sign_again();
    assert!(matches!(
        scene.open_as(&scene.alice, now),
        Err(CircleError::Malformed(_))
    ));

    let mut scene = Scene::new();
    scene.sealed.ciphertext = vec![Suite::DndkGcm as u8];
    scene.sign_again();
    assert!(matches!(
        scene.open_as(&scene.alice, now),
        Err(CircleError::Crypto(_))
    ));
}

#[test]
fn a_description_that_is_too_long_is_refused() {
    let owner = Account::new(OWNER);
    let seal = |length: usize| {
        let mut long = payload();
        long.picture.alt = Some("a".repeat(length));
        seal_story(
            &long,
            &header(),
            &owner.keys(),
            &owner.epoch,
            &[owner.recipient()],
        )
        .map(|_| ())
    };
    assert_eq!(seal(2000), Ok(()));
    // The first fits the buffer but not once it's padded and encrypted.
    let room = MAX_CIPHERTEXT - serde_json::to_vec(&payload()).expect("json").len();
    for length in [room, MAX_CIPHERTEXT] {
        assert_eq!(seal(length), Err(malformed(TOO_LARGE)), "{length}");
    }
}

#[test]
fn secrets_stay_out_of_debug_output() {
    let scene = Scene::new();
    assert_eq!(format!("{:?}", scene.half), "ServiceHalf(<redacted>)");
    assert_eq!(format!("{:?}", payload()), "StoryPayload(<redacted>)");
    let mut picture = payload().picture.clone();
    assert!(!format!("{picture:?}").contains("catbird"));
    picture.zeroize();
    assert!(picture.key.is_empty() && picture.iv.is_empty() && picture.alt.is_none());
}

/// Fixed inputs and outputs for other implementations. The Circle service
/// recomputes the commitment, so these bytes are a contract.
#[test]
fn golden_values() {
    let context = story_context(&header(), &[7; 32]);
    let half = ServiceHalf([9; 32]);
    assert_eq!(half.expose(), &[9; 32]);
    let key = derive_story_key(&context, &[5; 32], &half);
    let commitment = commit_to_service_half(&context, &half);
    let list = [vec![1; 2], vec![2; 3]];
    let digest = |bytes: Vec<u8>| hex::encode(Sha256::digest(bytes));
    let values = [
        hex::encode(context),
        hex::encode(commitment),
        hex::encode(key.as_slice()),
        digest(wrap_aad(&context, &commitment, &[3; 32])),
        digest(payload_aad(&context, &commitment)),
        digest(signature_message(&context, &commitment, &list, &[4; 5])),
    ];
    assert_eq!(values, GOLDEN);
}

const GOLDEN: [&str; 6] = [
    "e20bdba5fd7def86a3301fa5785667f378a688443332e7e7a1bc654a40299e15",
    "a2164b33f16805264f727b6bac13961f20f31ad3c653307ed5ed78884a54ecd5",
    "027a1da89e88fdd6b7973223f9c1e0123208de0345163ccd4da95d59d3892c25",
    "5f77935b5725f8f682a4b50dcf90c2075859c33e0d546f6e72414c7fdf23ea80",
    "1b107d7f86be004bdba40457546c8ad919e1f1b9f01ae744a095d74ca12e553d",
    "3f0a3959e0b6d16ce579846d1776e71222007c462ec2c7314ddfd64cf33a23cc",
];
