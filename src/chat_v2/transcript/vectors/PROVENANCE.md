# Vendored golden vector provenance

`mls_ds_transcript_vectors.json` is **not authored here**. It is a verbatim
subset of a fixture owned by the `mls-ds` server, vendored so that this crate's
tests cannot depend on a path that escapes the repository. The same is true of
`mls_ds_fingerprint_vectors.json`, `mls_ds_signing_domain_vectors.json` and
`mls_ds_invite_link_signing_vectors.json`.

**mls-ds remains the authority for these bytes.** The hashes below are what let
a future session *detect* server-side drift rather than argue about whether it
happened.

## Source

| | |
|---|---|
| Source repo | `mls-ds` (workspace sibling `Catbird+Petrel/mls-ds`) |
| Source path | `server/tests/fixtures/mls_chat_contract_vectors.json` |
| Source revision | `425e149fc8682623c0a94e58ce51793c73df7ecc` |
| Vendored on | 2026-08-15 |

`mls_ds_signing_domain_vectors.json` came later, from a different source file at
a different revision:

| | |
|---|---|
| Source repo | `mls-ds` |
| Source path | `server/tests/fixtures/mls_chat_signing_domain_vectors.json` |
| Source revision | `ceed1595117ea0945cfd75677decc3d6ba6cb57b` (tree `2f07abd0d3306dae9e822ac2cadfcc6681fa007f`) |
| Vendored on | 2026-11-07 (first vendored 2026-08-20 from `ec5028ce`) |

That revision is **local to this machine and unpushed** at vendoring time. A
drift check that cannot resolve it is looking at a checkout the seal has not
reached yet — resolve the hash below against the file's bytes instead.

The revision is recorded as a **commit hash, not a ref name**. `main` moves; the
hash is what a drift check can actually compare against.

## Source file hashes at vendoring time

SHA-256 of each source file, read from the tracked object at that revision
(`/usr/bin/git show <rev>:<path> | shasum -a 256`):

| File | SHA-256 |
|---|---|
| `server/tests/fixtures/mls_chat_contract_vectors.json` | `96044be0c06e3dd43cbe77b7ac29c1ecfcee1922782b1c5e74258768b1aa3c6d` |
| `server/src/chat_protocol/transcript.rs` | `ddda5d11005143f74b61286f36a826f178a71b3c51b69f5c7d8f4519262849ad` |

`transcript.rs` is hashed too even though nothing is vendored from it, because
it is the implementation these vectors describe. If the encoder changes, the
vectors may still hash-match while no longer meaning what they did.

For the 10-case signing-domain vectors, re-vendored verbatim at `ceed1595` when
`applicationSendBody` gained the signed `sendCounter`:

| File | SHA-256 |
|---|---|
| `server/tests/fixtures/mls_chat_signing_domain_vectors.json` | `471ee7bac032142b79782d434b685900f7755c710b3a9378e3cb3a5a3c4ab1ac` |

The first vendoring (`ec5028ce`, `5533e6457fe4dc1b45fe7ff014940a6aea91657d23bf3d5b1493ac65aeefe984`)
predates `sendCounter`; its `applicationSendBody` no longer projects through
the current contract.

Not yet vendored, recorded for the slice that needs it (S7c, control
fingerprints):

| File | SHA-256 |
|---|---|
| `server/tests/fixtures/mls_chat_control_fingerprint_source.json` | `f33406a5d99dba3b604da108c4df2e53d70531b9fa0be14b21e2db94ba07b311` |

## The embedded lexicon contract

`blue.catbird.chat.defs.json` is the contract the projection walks, and it must
be **the same bytes the server embeds** — the server reaches it through
`include_str!("../../../lexicon/blue/catbird/chat/blue.catbird.chat.defs.json")`.

| | |
|---|---|
| Source path | `PetrelCatbird/lexicons/blue/catbird/chat/blue.catbird.chat.defs.json` (canonical); mls-ds mirror `lexicon/blue/catbird/chat/blue.catbird.chat.defs.json` |
| Source revision | `e782e46ca8489c881517186fe0bf1a9c35c99634` (PetrelCatbird, tree `d9a3c6cfc19c439435332b7d85c8ff80e5edb3af`) |
| SHA-256 | `cf931d0fda7b68082f7f0ac9105dd62122692ee35afbf0ddf7eb2d134340f848` |
| Size / defs | 236,397 bytes / 258 definitions |
| Prior SHA-256 | `1c21d1b04555c800a0491e997b74e3185520b0634362e68a2a27e6b8babdb075` @ PetrelCatbird `e4227af6`, 235,876 bytes / 258 definitions; `3764fc1be74a50e72ca9201eb2793357aaec3b27a7024a3e97e1d9e33ef7aab6` @ `b740c2cc`, 234,853 bytes / 258 definitions |
| Earlier SHA-256 | `eb3af0eb332f4ea28d99b97f83aface8e7409d456b69be0d19b4bcb9f108c8ad` @ PetrelCatbird `0f4f58a2`, 233,296 bytes; `125b7462eac11e4a46cfda5c1d6de154567c8903844cf2be93ca2d7c0f301581` @ `c517b5db`, 232,961 bytes; `fca4178c643f4468fc896b38ad258e477f14e6565d094f7f3237c1863be97e39` @ `df7653aa`, 231,566 bytes / 257 definitions; `a2e783d38ababcb5e7572c0b4b95d7db9a8d50427a2aeca28db279bfaca0da5d` @ `f102084e` (unchanged through `854142ea`), 230,449 bytes / 257 definitions |

**The changes from `a2e783d3…` to `fca4178c…`** are the C33 opening-evidence
extension (see the cutover section below): a required `archiveCommitment` on
`directRequestPublicationBody` and `directRequestApplicationAad`, a required
`sequencerReceipt` on `directRequestPublishedReceipt`, and a required
`sequencerReceipt` plus closed `publicationReceipt` union on
`directRequestEntry`. The definition count is unchanged at 257.

**The changes from `fca4178c…` to `125b7462…`** are the account-deletion
evidence: a new `accountDeletionAuthority` definition (the sequencer's signed
attestation: `sequencerDid`, `keyId`, 64-byte `signature`) and a required
`sequencerAuthority` on `accountDeletedEntry`, raising the count to 258. The
same PetrelCatbird revision also adds a required `accountDeletions` array of
`accountDeletedEntry` to the `blue.catbird.chat.getConversationState` output
(SHA-256 `c0e9054443a1c56b701fc545639c8ffdc19a58b34f6e09fa273f7c3d3cd23d22`);
that file is not vendored here.

**The changes from `125b7462…` to `eb3af0eb…`** are the opening-ciphertext
prune: `directRequestEntry.signedRequest` is no longer required, and a new
optional `payloadPruned` boolean is true exactly when `signedRequest` is
omitted because the opening ciphertext was pruned (every frozen-audience
recipient device acknowledged it, the sender's account was deleted, the
request expired, or it reached the 30-day retention ceiling). Receipts and
all other entry fields remain verbatim. The definition count is unchanged at 258.

**The changes from `eb3af0eb…` to `3764fc1b…`** are the direct-request sender
attestation: `originalSenderAttestation` is required on
`directRequestPublicationBody` and optional on `applicationAad`.

**The changes from `3764fc1b…` to `1c21d1b0…`** are the per-device send order:
`applicationSendBody` requires a signed `sendCounter` (1 to 2^53−1). A sequencer
accepts a first-seen `messageId` only if (`prior.generation`, `prior.epoch`,
`sendCounter`) exceeds the device's last accepted send in the conversation and
refuses it `StaleSend` otherwise; an exact replay of an accepted send still
returns its stored outcome. The definition count is unchanged at 258.

**The changes from `1c21d1b0…` to `cf931d0f…`** are the signed leaf-recovery
request: `leafRecoveryView` gains an optional `signedRequest`
(`#signedLeafRecoveryRequest`), the requester device's exact signed
`requestLeafRecovery`, present exactly when that request created the recovery.
An acceptance-created recovery carries none. The definition count is unchanged
at 258.

**Verified identical across every live copy at sync time** — this vendored copy,
`PetrelCatbird/lexicons/` (the canonical codegen source), and the mls-ds mirror
the server embeds all hash to `cf931d0f…`.

To re-check:

```sh
cd Catbird+Petrel/catbird-mls
/usr/bin/git -C ../PetrelCatbird show e782e46ca8489c881517186fe0bf1a9c35c99634:lexicons/blue/catbird/chat/blue.catbird.chat.defs.json | shasum -a 256
shasum -a 256 src/chat_v2/transcript/vectors/blue.catbird.chat.defs.json ../mls-ds/lexicon/blue/catbird/chat/blue.catbird.chat.defs.json
python3 scripts/generate_chat_schema.py --check-mirror
```

**The contract does not encode the UUID-bytes rule.** `operationId` and
`deviceId` are declared as plain strings with no `format`. What makes them
sixteen raw bytes is a hardcoded set of four reference names in the projection
code, mirrored from the server. See `contract.rs`'s module documentation; a test
pins that these definitions really are plain strings, so nobody tries to derive
the rule from the schema.

## What was lifted

Both vendored files come from the **same source file at the same revision**, so
the hash above covers both.

### `mls_ds_fingerprint_vectors.json` (S7c)

- `applicationEntryFingerprint` — the six-field projection, its canonical
  DAG-CBOR hex, and the resulting fingerprint
- `controlEntryFingerprints` — the domain, the eight `projectionFields`, the
  `ordinaryServerFields` / `nonemptyServerFields` rules, and **all thirteen
  cases**, each with its `serverFields`, `uuidBytePaths`, `base64BytePaths`,
  canonical DAG-CBOR hex, and fingerprint

Per case, fourteen keys are now kept. Twelve came with the original S7c
vendoring; `signingDomain` and `signingTranscriptHex` were **re-lifted from the
same source file at the same recorded revision** once it became clear what their
absence cost — see below. Still dropped as belonging to later slices:
`unsignedSigningProjectionCanonicalDagCborHex`, `signedRequestRef`, and
`historicalPublicKeyRef`, together with the top-level `historicalPublicKeys` /
`authoritativeReferenceBindings`. **Dropping is not editing** — no kept value is
altered, and the omitted keys are still in the source file at the recorded
revision for whichever slice needs them.

#### Why the two signing keys came back

The domain table in `transcript/mod.rs` is transcribed by hand from the server's
`signed_mutation_kinds!` macro, and a single wrong byte produces signatures that
verify locally and nowhere else. With `signingDomain` dropped, exactly **one** of
the twenty-four domains — `CATBIRD-CHAT-BLOB-DELETE`, from the transcript
vectors' `signedMutator` — was pinned against server bytes. The other
twenty-three rested on the transcription being right.

Re-lifting these two keys pins **fourteen of the twenty-four**: the thirteen
control entries plus blob-delete. `fingerprint_tests.rs` asserts, per case, that
this crate holds exactly one domain spelled identically to the server's
(terminal NUL included) and that the case's transcript begins with those bytes.

The remaining **ten had no server vector in this fixture at all** and rested
on the transcribed table alone: `deviceEnrollmentBody`,
`keyPackageReplenishmentBody`, `deviceRevocationBody`,
`blobUploadPreparationBody`, `applicationSendBody`, `typingBody`,
`leafRecoveryRequestBody`, `leafRecoveryCancellationBody`,
`welcomeAcknowledgementBody`, and `welcomeRejectionBody`. **They are now pinned**
by `mls_ds_signing_domain_vectors.json`, described below. `fingerprint_tests.rs`
still names the ten, but as "pinned by the other fixture, not this one" —
scope, not a gap.

The `uuidBytePaths` / `base64BytePaths` lists are what make these usable without
reimplementing the lexicon contract: they declare, by dotted path and at every
depth, which fields are raw 16-byte UUIDs and which are base64 byte strings.

### `mls_ds_transcript_vectors.json` (S7a/S7b)

Four sections, copied without modification:

- `canonicalOrdering` — string and byte array ordering
- `dagCbor` — a two-key map with its canonical hex and SHA-256
- `ed25519` — public key, message, signature, and a one-byte mutated signature
- `signedMutator` — a full `blobDeletionBody`, its `uuidByteFields` list, the
  canonical DAG-CBOR hex, the domain-prefixed transcript hex, request digest,
  public key, signature, and a declared field mutation with its expected bytes

Keys are sorted and the JSON is re-indented; **no value is altered**. That makes
the vendored file diffable against a freshly extracted subset.

### `mls_ds_signing_domain_vectors.json` (the ten remaining domains)

Vendored **verbatim** — the whole source file, byte for byte, not a subset. Its
SHA-256 above is therefore also the vendored file's.

Ten cases, one per signing domain with no control entry, each carrying the
same key names the `signedMutator` vector uses: the wire `body`, its
`uuidByteFields`, `canonicalUnsignedDagCborHex`, `transcriptHex`,
`canonicalRequestDigestHex`, `publicKeyHex`, `signatureHex`, and a declared
one-field `mutation` with `mutatedTranscriptHex` / `mutatedRequestDigestHex`. No
new field kind was invented; `bodyName` and `signingDomain` are the only
additions, and both already exist on the control cases.

**How the server produced them.** Not by re-implementing the construction — that
would prove nothing. Each body is handed to the server's own
`decode_canonical_signed_mutation`, the entry point its live handlers call,
which selects the domain from `SignedMutationKind`, projects the body through
the closed lexicon contract, and builds the transcript. The harness signs *those*
bytes with a fixed test-only Ed25519 seed and re-enters through
`decode_and_verify_signed_mutation`, so every case is one the server has
actually accepted, key-id binding included. A body the live contract rejects
fails the run rather than being quietly encoded. See
`mls-ds/server/tests/chat_protocol_signing_domain_vectors.rs`; regenerate with
`CATBIRD_REGENERATE_SIGNING_DOMAIN_VECTORS=1`.

**Why it is a separate file on the server side.** The ten cases deliberately
do not extend `mls_chat_contract_vectors.json`. That file's bytes are hashed
into frozen generated-artifact provenance
(`docs/generated-artifacts/chat-application-v1/manifest.json`, via its
`contractSources` list). Editing it desyncs that record silently, and the guard
that would catch the desync cannot even run from a checkout where the
generated-artifact tree is absent — which is the state of this workspace.

**The signing key is deliberately not the RFC 8032 one.** The `signedMutator`
vector signs under the RFC 8032 test key; these ten use a different fixed
seed, so a case cross-wired between the two fixtures fails its key-id binding
instead of silently verifying.

`domain_vector_tests.rs` consumes them: it rebuilds each transcript from the
wire body through this crate's own projection, checks all three hex products,
verifies the server's signature over the locally rebuilt bytes, replays the
declared mutation to prove the signature covers that field, and cross-checks
each case's `uuidByteFields` against the contract-derived UUID set — the same
independent-sources check `contract_tests.rs` runs for blob-delete.

### `mls_ds_invite_link_signing_vectors.json` (the six invite-link domains)

Vendored **verbatim** on 2026-12-03 — the whole source file, byte for byte.

| | |
|---|---|
| Source repo | `mls-ds` (`joshlacal/mls-ds`, merged to `main` in PR 88) |
| Source path | `server/tests/fixtures/mls_chat_invite_link_signing_vectors.json` |
| Source revision | `13a0c207f681b9e8478c7ea655ead463970ad5f0` |
| Source SHA-256 (= vendored file) | `af66852159f522a1f117a4f68c13ea2095fdb35d709dad1d0808258f2738789d` |
| Generator | `server/tests/common/invite_link_signing_vectors.rs` (`71a9ebb2f226de2ad943d8666671fb29aa5fd0d9685e3134a73752c64fd12930` at that revision) |
| Encoder | `server/src/chat_protocol/transcript.rs` (`6547d67b4f4a6d832aaa4fb2452260d48b57646620b792af630dbde5e020730f` at that revision) |

The fixture's own `provenance` block pins the lexicon it was built against:
`PetrelCatbird` revision `d0de61f1abf1b15defb09b9d6312c978ba345a7f`,
`blue.catbird.chat.defs.json` SHA-256
`5468775fb3f8afdf9bc1de565e25b0150d3b2c4c04eb7890cd03d7a77904ae55`, corpus
revision `bfaa1533cb8dcc60ee0e6fa983cdc83457e3e97f`. That SHA-256 equals the
`blue.catbird.chat.defs.json` vendored here, and a test asserts it.

Six cases, one per signed-mutation kind added for invite links:
`inviteLinkCreateBody`, `inviteLinkRevokeBody`, `inviteLinkRedemptionBody`,
`joinRequestApproveBody`, `joinRequestRejectBody`, `joinRequestWithdrawBody`.
Each carries the same keys as the eleven-case fixture and was produced the same
way (the server's `decode_canonical_signed_mutation`, signed with the same
fixed test-only seed, re-entered through `decode_and_verify_signed_mutation`).

**What the cases pin.** The signing preimage of each signed body: the domain
constant, the canonical DAG-CBOR projection, the domain-prefixed transcript,
the request digest, an Ed25519 signature over that transcript, and a declared
one-field mutation that must change the transcript and break the signature.

**What they do not pin.** Control-entry fingerprints for the four kinds that
have a control entry (`inviteLinkCreate`, `inviteLinkRevoke`,
`inviteLinkRedemption`, `joinRequestApprove`) — the thirteen-case fingerprint
corpus was not extended. Nor the invite-link proof: `linkProofSignature` in the
redemption body is fixed filler, and the proof's own domain
(`CATBIRD-CHAT-INVITE-LINK-PROOF\0`) is tested elsewhere.

**Why a sibling file.** mls-ds left the eleven-case fixture byte-identical
because clients vendor it verbatim; extending it would have silently changed
the bytes this crate already hashes above.

`invite_link_vector_tests.rs` consumes them through the same check functions
`domain_vector_tests.rs` uses, plus its own accounting: exactly these six body
names in enum order, domains disjoint from every other vendored fixture (and,
with them, covering every `SignedMutationKind`), the same test public key as
the eleven, and the lexicon pin above.

**Refreshing.** Regenerate on the server side
(`CATBIRD_REGENERATE_INVITE_LINK_SIGNING_VECTORS=1 cargo test --test
chat_protocol_signing_domain_vectors` in `mls-ds/server`), merge it, then copy
the file verbatim from the new revision with `git show <rev>:<path>` and update
the revision and hashes in this table. If a refreshed case fails here, report
it: never edit the fixture or the encoder to make them agree.

## Re-lifting

```sh
cd Catbird+Petrel/mls-ds
/usr/bin/git show <rev>:server/tests/fixtures/mls_chat_contract_vectors.json > /tmp/src.json
/usr/bin/git show <rev>:server/tests/fixtures/mls_chat_contract_vectors.json | shasum -a 256
```

Note that these fixtures are **tracked in git but absent from the mls-ds working
tree** at its current detached revision — see the detached-HEAD trap in
`HANDOFF.md`. Read them through `git show`, not the filesystem.

## C33 opening evidence clean cutover (2026-11-03)

`direct_request_vectors.json` and the embedded lexicon are mirrored from
`mls-ds/server/tests/fixtures/direct_request_vectors.json` and
`mls-ds/lexicon/blue/catbird/chat/blue.catbird.chat.defs.json` for the mandatory
opening-evidence extension. Protocol version `2`, signing domains, and
`encryptedIntroduction1` remain unchanged; incomplete earlier requests are rejected.
The publication and application AAD require the same 32-byte blinded
`archiveCommitment`. Published outcomes require an I13 `sequencerReceipt`;
opening entries retain that receipt and the full signed `publicationReceipt`.
The entry ID is the signed `firstMessageId`.
The embedded lexicon for this cutover was PetrelCatbird
`df7653aa530cadaf5d24263ef74a54c688571169`, SHA-256
`fca4178c643f4468fc896b38ad258e477f14e6565d094f7f3237c1863be97e39`; the
current copy (`c517b5db`, `125b7462…`) adds only the account-deletion evidence
(see [The embedded lexicon contract](#the-embedded-lexicon-contract)).

The independent opening oracle contains canonical `MLSMessagePayload` JSON,
a fixed secret frame nonce, its HMAC-SHA256 commitment, and a deterministic
RFC6979 P-256 I13 receipt. Only the publication and published-outcome golden
transcripts/digests change; the client compares all golden bytes unchanged.
The encrypted introduction uses a canonical version-two CBOR envelope carrying
the nonce and structured payload; the canonical JSON archive frame is captured
before encryption and reproduced byte-for-byte after decryption. This keeps
the existing maximum UTF-8 text and ciphertext resource gates intact.

## The standing rule

If a vendored vector ever fails against this crate's encoder, **that is a
finding to report, not a vector to adjust.** The server is the authority. A
vector edited to make a test pass destroys the only thing these files are for.
