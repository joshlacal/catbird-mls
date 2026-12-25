# Architecture

```text
   Device A (Catbird app)                         Device B
 ┌──────────────────────────┐                 ┌──────────────────┐
 │ Swift / Kotlin / web UI  │                 │       ...        │
 │   └─ CatbirdMlsClient    │                 └────────┬─────────┘
 │       • MLS groups       │                          │
 │       • SQLCipher DB     │   signed requests,       │
 │       • Partridge archive│   MLS ciphertext         │
 └───────┬──────┬─────┬─────┘                          │
         │      │     │                                │
         │      │     ▼                                ▼
         │      │ ┌────────────────────────────────────────────────────┐
         │      │ │ mls-ds (#mls_ds — MLS delivery & receipts ONLY)    │
         │      │ │  devices, KeyPackages, Welcomes, ordering,         │
         │      │ │  I13 receipts, push wakes, federation              │
         │      │ └────────────────────────────────────────────────────┘
         │      │ epoch & custodian witness / v3 share custody
         │      ▼
         │ ┌───────────────────────────────────────────────────────────┐
         │ │ labyrinth-witness (#labyrinth_witness)                    │
         │ │ labyrinth-recovery (#labyrinth_recovery)                  │
         │ └───────────────────────────────────────────────────────────┘
         │ Spaces (blue.catbird.partridge.*), public device & mailboxKeys
         ▼
   ┌─────────────────────────────────────────────┐
   │ Member PDSes / atproto-spacesd (#atproto_spaces) │
   │  public: chat.device, chat.declaration,     │
   │          partridge.mailboxKeys              │
   │  Spaces: personal mailbox + owner-authority │
   │          conversation shards (Ed25519 cap)  │
   └─────────────────────────────────────────────┘
```

## Who does what

**The client** holds every secret. It runs the MLS state machine, encrypts and decrypts messages, verifies everything the servers return, keeps its state in an encrypted local database, and archives history with Partridge (`labyrinth` crate, wire namespace `blue.catbird.partridge.*`). Native apps drive `CatbirdMlsClient`. Browsers drive `WasmMlsClient` in a dedicated worker with an encrypted SQLite database in the Origin Private File System (OPFS).

**The home delivery service (`mls-ds`, `#mls_ds`).** Each account names one delivery service in a public record on its PDS (`blue.catbird.chat.declaration/self`). Standalone services can handle history backups. The delivery server still includes Partridge routes and Space hosting for compatibility. Its delivery responsibilities include the following.

- enrolls the account's devices and stores their KeyPackages;
- accepts each conversation's entries (MLS Commits, application messages, membership and policy changes, admin-signed `generation+1` sequencer migrations), orders them, and signs an **`I13` sequencer receipt** (`{sequencerDid}#mls-receipt-N`) for each;
- holds Welcomes until the joining device fetches them;
- sends push wakes through the app's push gateway;
- relays to and from other delivery services when members' accounts use different ones.

The service that created (or was migrated to via admin-signed reset) a conversation is its **sequencer**: it assigns every entry's sequence number and signs its receipt. Clients archive epoch-scoped `SequencerReceiptKeyBinding` and `MemberDeviceKeyBinding` records (`CB-44`) so cold restore verifies historical `I13` receipts offline even if an older sequencer is permanently offline.

**The PDS & `#atproto_spaces` (`atproto-spacesd`).** Publishes the account's chat devices (`blue.catbird.chat.device`), revocations, and public history epoch heads (`blue.catbird.partridge.mailboxKeys`). It (or its delegated `atproto-spacesd` sidecar, `CB-46`) hosts the account's personal mailbox Space (`at:space/{did}/blue.catbird.partridge.mailbox/self`) and the writer's owner-authority conversation shard (`at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`, `CB-45`), read directly by peers using deterministic Ed25519 `catbird-space-read-cap+jwt` capability proofs.

**`labyrinth-witness` (`#labyrinth_witness`) and `labyrinth-recovery` (`#labyrinth_recovery`).** `labyrinth-witness` maintains a monotonic transparency log of `EpochPublic` heads and `RecoveryCustodianBinding` records (`CB-47`) cross-checked against public PDS records by `CompositeDirectory`, reinforced in MLS trees by the `0xFF02` leaf capability floor (`Workstream D`). `labyrinth-recovery` stores rate-limited, hybrid-PQ-sealed 32-byte v3 recovery shares with an fsynced external tombstone journal (`CB-48`).

## Inside the crate

| Area | Source | What it does |
|---|---|---|
| Client | `src/client/` | `CatbirdMlsClient`: enrollment, live data plane (`live_plane.rs`), sync (`live_sync.rs`), chat wire format (`chat_wire.rs`, Petrel Rust types), `0xFF02` leaf floor (`partridge_leaf_ext.rs`), sequencer migration (`sequencer_migration.rs`), QR rendezvous (`qr_rendezvous.rs`), and Partridge archive (`native_archive.rs`, `native_archive_space.rs`) |
| Platform traits | `src/client/traits.rs` | `PlatformKeyStore`, `PlatformTransport`, `PlatformChangeObserver` |
| Storage | `src/storage/` | Per-account SQLCipher database (`openmls_kv` CBOR codec v2), `TornWriteVfs` test VFS, and shared WASM storage helpers |
| Push | `src/push/` | `process_push_notification` for the iOS Notification Service Extension and Android's push handler |
| Metadata | `src/metadata.rs` | Encrypted group titles, descriptions and avatar pointers (`ChaCha20-Poly1305` under MLS exporter) |
| Partridge / Labyrinth wiring | `src/labyrinth/` | Decoupled `#labyrinth_witness`, `#labyrinth_recovery`, PDS, and `#atproto_spaces` (`catbird-space-read-cap+jwt`) transports and session setup |
| Circles | `src/circles/`, `src/labyrinth/session/circle_roster.rs` | Encrypted private social feeds, the owner-approved member list that decides who receives a key, and the encryption for stories that end after a day (`story.rs`) |
| Verification | `src/kani_proofs.rs`, `src/sim_hooks.rs` | Kani CBMC proof harnesses on production kernels and deterministic simulation fault hooks |
| FFI | `src/ffi/` | UniFFI exports (`uniffi_exports.rs`, `circles_ffi.rs`, `circle_roster_ffi.rs`, `circle_story_ffi.rs`) |
| Legacy engine | `src/orchestrator/`, `src/mls_engine_context.rs`, `src/engine.rs` | Previous client generation, compiled only under `legacy-orchestrator` and unused by production apps |

The ciphersuite is `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (`0x0010`), using a pinned fork of [OpenMLS](https://github.com/joshlacal/openmls) (`=0.10.0-rc.1`) with `libcrux` providing hybrid post-quantum cryptography.

## What lives where

| Data | Where |
|---|---|
| MLS group state, device signing key, local message history | The device's encrypted SQLCipher / OPFS `sqlite3mc` database (and platform keychain for database & signing keys) |
| MLS ciphertext of each live message | `mls-ds`, until every non-dormant recipient account acknowledges it (after 72 hours minimum) and never more than 30 days |
| Encrypted long-term history, control-seq markers, MEKs | Owner-authority conversation shards (`at:space/{writerDid}/blue.catbird.partridge.conversation/{id}-{gen}`) on each writer's PDS or `atproto-spacesd`, plus periodic `ownerBatch` checkpoints in the personal mailbox Space |
| Recovery bundles, offline `I13` key bindings, `CircleOwnerState` | Account's personal mailbox Space (`at:space/{did}/blue.catbird.partridge.mailbox/self`); v3 server share on `#labyrinth_recovery` |
| Epoch-head & custodian transparency chain | Public PDS (`blue.catbird.partridge.mailboxKeys`), `#labyrinth_witness`, and MLS `0xFF02` leaf floor extensions |
| Encrypted group title, description and avatar pointer | `mls-ds`, as the latest per-epoch encrypted metadata snapshot |
| Encrypted avatar images and attachments | Blobs in the uploader's Space on its PDS / `atproto-spacesd` |
| Device public keys | Public PDS (`blue.catbird.chat.device`) and `mls-ds` |
