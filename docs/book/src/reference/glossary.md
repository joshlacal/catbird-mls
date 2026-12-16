# Glossary

**`0xFF02` (`PartridgeEpochFloorExt`).** Private MLS leaf extension carrying a member's monotonic Partridge epoch floor, genesis ID, and `pk_hash` so peers enforce an MLS-tree-authenticated rollback floor (`Workstream D`).

**Account.** An AT Protocol identity (DID).

**Archive commitment.** `HMAC-SHA256(frameNonce, frame)`, carried in a message's MLS AAD and its sequencer receipt.

**`atproto-spacesd` (`#atproto_spaces`).** Standalone content-blind AT Protocol Spaces sidecar hosting personal mailboxes and owner-authority conversation shards for PDSes without built-in Spaces (`CB-46`).

**C33 / direct request.** A first conversation between two accounts. When they use different delivery services, the one whose DID sorts first coordinates.

**Conversation, generation.** A conversation has a UUIDv4 ID; each reset (or `P2-5a` sequencer migration) starts a new generation with a new MLS group.

**Delivery service / home DS (`#mls_ds`).** The server an account names in `blue.catbird.chat.declaration/self`. Catbird's is `mls-ds`. Handles MLS delivery and `I13` receipts. Current servers also expose Partridge compatibility routes.

**Device.** One install, with a UUIDv4 device ID and an Ed25519 signing key.

**Entry.** Anything the sequencer orders in a conversation: a message, Commit, membership or policy change, or reset/migration.

**Hard Shred.** Explicit per-message cryptographic erasure via the GGM `VaultKeyTable` in Partridge archives (`Workstream D`).

**KeyPackage.** A device's published MLS key material that lets others add it to a group.

**`labyrinth-recovery` (`#labyrinth_recovery`).** Standalone rate-limited, hybrid-PQ-sealed v3 recovery-share custodian authenticated by witnessed `RecoveryCustodianBinding` (`CB-48`).

**`labyrinth-witness` (`#labyrinth_witness`).** Standalone monotonic `EpochPublic` head and `RecoveryCustodianBinding` transparency witness (`CB-47`).

**Leaf.** A device's position in an MLS group's ratchet tree.

**Leaf recovery.** The flow by which a current member adds a device to a group with a Welcome.

**Original-sender attestation.** The sender device's Ed25519 signature over the sender DID/device/key, thread ID, message ID and archive commitment.

**Partridge (`labyrinth` crate, `blue.catbird.partridge.*`).** Catbird's encrypted, recoverable history and multi-device state layer over AT Protocol Spaces (currently in the `labyrinth` crate/repo; wire namespace `blue.catbird.partridge.*`).

**PDS.** The account's AT Protocol Personal Data Server.

**Sequencer.** The delivery service governing a conversation generation; it assigns sequence numbers and signs `I13` receipts.

**Sequencer receipt (`I13`).** The sequencer's ES256 signature (`{sequencerDid}#mls-receipt-N`) over an entry's position and archive commitment, offline-verifiable via archived `SequencerReceiptKeyBinding` records (`CB-44`).

**Space.** AT Protocol permissioned data, used for personal mailboxes, owner-authority conversation shards (`catbird-space-read-cap+jwt`), and Circles.

**Suite `0x0010` (`ML-KEM-768 + X25519`).** The IETF `draft-ietf-mls-pq-ciphersuites` hybrid post-quantum MLS ciphersuite (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) combining `ML-KEM-768` and `X25519` (superseding historical `0x004D` X-Wing).
