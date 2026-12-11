# catbird-mls

Shared Rust client engine behind Catbird's end-to-end encrypted 1:1 and group chat on the AT Protocol. One crate drives iOS, iPadOS, macOS (`CatbirdMLSCore` + Notification Service Extension), Android (`mlsffi` via UniFFI), browser WebAssembly (`catbird-mls-web`), Tauri desktop (`catmos`), terminal CLI/TUI (`catmos-cli`), and headless bots (`BIRDaemon`).

## Capabilities

- **Post-quantum MLS (`0x0010`):** OpenMLS `0.10.0-rc.1` (`draft-ietf-mls-pq-ciphersuites`) with hybrid ciphersuite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (`0x0010`, combining `ML-KEM-768` and `X25519`), staged Commits, and signed `I13` sequencer receipts.
- **Zero-trust encrypted group invite links:** Fragment-isolated 32-byte `inviteSecret` links (`create_invite_link`, `preview_invite_link`, `redeem_invite_link`, `resolve_join_request`, `withdraw_join_request`, `revoke_invite_link`) supporting open, admin-approved, and allowlisted group onboarding without MLS external commits.
- **Encrypted history backup ([Labyrinth](https://github.com/joshlacal/labyrinth)):** Multi-device history archived into AT Protocol Spaces with `Hawk HPKE`, `AES-256-DNDK-GCM`, `PADMÉ` padding, 40-character `GF(32)` recovery codes, Passkey PRF, and 6-digit `CPace + ML-KEM-768` pairing.
- **Single encrypted local database:** Per-account `SQLCipher` storage on native platforms (`sqlite3mc` over OPFS in `catbird-mls-web`) with cross-process `PRAGMA data_version` coordination for iOS push extensions.

## Documentation

- [Developer book](docs/book/src/SUMMARY.md) with [build prerequisites](docs/book/src/guide/building.md) and a [client integration guide](docs/book/src/guide/integrating.md).
- [Catbird documentation hub](https://docs.catbird.blue/mls/07-catbird-mls) for the messaging stack.
- Rust API reference (rustdoc, rebuilt from `main`): <https://joshlacal.github.io/catbird-mls/> (start at `catbird_mls`)
- Android JNI build workflow: [ANDROID_BUILD_GUIDE.md](ANDROID_BUILD_GUIDE.md)
