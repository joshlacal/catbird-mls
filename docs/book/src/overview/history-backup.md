# History backup with Partridge (`labyrinth`)

MLS deliberately forgets: old epoch keys are deleted, and the delivery service deletes ciphertext once it has been delivered. Catbird keeps long-term, encrypted history with [Partridge / Labyrinth](https://joshlacal.github.io/labyrinth/) (implemented in the `labyrinth` crate using the active **`blue.catbird.partridge.*`** wire and lexicon namespace), an adaptation of Meta's Labyrinth 1.1 protocol on AT Protocol Spaces. Its book covers the cryptographic design in full; this page covers how `catbird-mls` integrates it after the 5-plane `mls-ds` decoupling (`CB-44`–`CB-48`) and Workstreams C & D (`#85`, `#86`).

## Decoupled storage & what is archived

The target design separates backup services from delivery. Current clients can still use the verified home delivery service for compatibility. Whether a conversation is backed up is a **conversation policy**, visible to every member. `set_history_backup_enabled` publishes it as an MLS-authenticated, sequenced change: any active member may turn backup off, and turning it back on is a separate signed action.

While backup is on and the account has it enabled, each message the device sends or receives is queued for the archive with its frame, frame nonce, `I13` sequencer receipt, MLS coordinates, and original-sender attestation. Sequenced control transitions also archive encrypted **control-seq markers** (`P2-6`) so readers distinguish legitimate non-message `I13` sequence numbers from missing application messages (`missing_receipt_seqs` in `HistoryPage`). The app writes the queue out with `flush_labyrinth_queue`; nothing is flushed on the send path itself, so apps should call it after sending and syncing and before suspending. A failed flush keeps the queued rows.

Each writer encrypts its archive batches with key-committing **`AES-256-DNDK-GCM` using v6 MLS-bound AAD** (`Workstream D`, binding MLS group/epoch/message coordinates into the archive ciphertext and verified on load via `verify_loaded_message_mls_binding`) and writes them to its own **owner-authority conversation shard** (`at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`, `CB-45`) on its PDS or `#atproto_spaces` (`atproto-spacesd`, `CB-46`). Peers authenticate directly to each writer's Space host using deterministic Ed25519 `catbird-space-read-cap+jwt` capability proofs without exposing plaintext member lists. Receiving devices write witness copies in their own shards, and clients persist epoch-scoped `SequencerReceiptKeyBinding` and `MemberDeviceKeyBinding` records (`CB-44`) plus periodic `ownerBatch` checkpoints in the account's personal mailbox Space (`at:space/{did}/blue.catbird.partridge.mailbox/self`) so history survives offline peer shards and retired sequencers.

## Recovery, device handoff, and Hard Shred

| API | Purpose |
|---|---|
| `setup_recovery_code`, `setup_recovery_code_with_receipt` | Create a 40-character `GF(32)` recovery code (v3 erasable shares stored on standalone `#labyrinth_recovery` via witnessed `RecoveryCustodianBinding`, `CB-48`) |
| `register_passkey_prf`, `restore_with_passkey_prf` | Protect the recovery secret with a WebAuthn passkey PRF output (with `rpId` binding), and restore with it |
| `restore_with_recovery_code` | Restore on a new device using dual-proof chain verification (`recoveryChainProof` anchored to a local pin or trusted MLS leaf) |
| `initiate_otc_pairing`, `complete_otc_pairing`, `start_otc_pairing`, `respond_otc_pairing` | Add a device with a 6-digit `CPace + ML-KEM-768` one-time code |
| Stateless QR Partridge handoff (`qr_rendezvous`) | Post-OAuth device-to-device QR handoff transferring Partridge epoch access without server-stored secrets |
| `list_recovery_methods`, `remove_recovery_method` | Inspect and revoke virtual-device recovery bundles and v3 custodian shares |
| Explicit Hard Shred (`PartridgeHardShredReport`) | Cryptographically shred per-message archive subkeys via the GGM `VaultKeyTable` (`Workstream D`, `#86`) alongside `unsend_message` author redactions |
| `labyrinth_status`, `labyrinth_recovery_presence` | Backup health, pending epoch publication status, and recovery method presence |

After restoring, `restore_conversation_from_owner_mailbox`, `import_conversation_history` and `verify_and_reindex_history` bring archived history back into the local database, merging reachable peer shards with `ownerBatch` gap rescue whenever `missing_receipt_seqs` detects an offline writer (`CB-45`). `rescue_conversation_on_kick` re-archives a conversation's locally held history into the account's own mailbox when the account is removed.

## Peer history keys & `0xFF02` rollback floor

To archive a message for other members, the client needs their current history keys. `CompositeDirectory` accepts a peer's epoch head only when the member's public PDS record (`blue.catbird.partridge.mailboxKeys`) and the standalone `#labyrinth_witness` (`labyrinth-witness`, `CB-47`) copy agree exactly. Witness responses are verified fail-closed against the witness's Ed25519 key resolved directly from the validated `#labyrinth_witness` `did:web` document; direct Rust callers constructing `WitnessDirectoryClient` must pass a non-optional `[u8; 32]` verifying key and chain `.with_witness_did_document(...)` when operating with multi-key witnesses (`witnessKeyId` rotation). Existing SQLCipher stores and `CatbirdMlsClientConfig` configurations transition without a database wipe (see `docs/WITNESS_TRUST_MIGRATION.md`). In addition, Partridge-enrolled MLS leaves advertise private leaf extension **`0xFF02`** (`PartridgeEpochFloorExt`, `Workstream D`), allowing peers to extract an MLS-tree-authenticated Partridge epoch floor (`enforce_partridge_mailbox_key_floor_with_genesis`) that blocks directory rollback even if a PDS and witness collude. If a member's history keys are reset from scratch (new genesis), the client refuses silent adoption: `propose_peer_repin` surfaces the old and new safety numbers with a 72-hour hold, and `repin_peer` accepts the new genesis once the hold has passed.

## Verification scope

The source contract describes how the client verifies and stores history. Restoring from a deployed Space host also depends on the account’s granted `blue.catbird.partridge.*` scopes, host support and the selected Apple or browser artifact. For the archive’s security assumptions, see the Labyrinth book’s [residual limitations](https://joshlacal.github.io/labyrinth/overview/security-model.html#residual-limitations).
