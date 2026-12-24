# Catbird MLS

`catbird-mls` is the client library behind Catbird's end-to-end encrypted chat and encrypted Circles. It implements the client side of Catbird's chat protocol on AT Protocol: [Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420) (MLS) groups with a hybrid post-quantum ciphersuite (`0x0010`), a delivery service that orders messages and signs receipts for them, and encrypted, recoverable history through [Labyrinth / Partridge](https://joshlacal.github.io/labyrinth/) (`blue.catbird.partridge.*`). One Rust crate serves iOS, macOS, Android and the web.

> **Status: Catbird 1.0 baseline (unaudited).** `catbird-mls` powers shipped Catbird 1.0 encrypted messaging on OpenMLS `0.10.0-rc.1` (`0x0010` `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`), encrypted group invite links, and 5-plane decoupled Partridge AT Protocol Space backups (`CB-44`–`CB-48`). It has not yet undergone an independent third-party cryptographic audit; treat every security property on these pages as an implemented, formally/adversarially tested engineering contract rather than an externally audited guarantee.

## Who this is for

- **Outside readers and security reviewers.** The *Overview* explains what is encrypted, what each server sees, how devices and groups are managed, and where the known gaps are.
- **Developers.** The *Developer guide* covers building the library for each platform, integrating the client and its platform traits, and the Swift package. The *API reference* is generated from the source.

## The pieces

| Component | Role |
|---|---|
| [`catbird-mls`](https://github.com/joshlacal/catbird-mls) | This library. MLS groups, the chat wire protocol (using Petrel Rust AT Protocol types), the local encrypted database, push handling, Circles crypto, and the Partridge (`labyrinth` crate) archive integration. Exposed to Swift and Kotlin through UniFFI. |
| [`mls-ds`](https://github.com/joshlacal/mls-ds) | Catbird's MLS delivery service (`#mls_ds`). It enrolls devices, stores KeyPackages, orders each conversation's entries, signs `I13` ES256 receipts (`{sequencerDid}#mls-receipt-N`), holds Welcomes, sends push wakes and federates with other delivery services. It does not possess MLS group secrets. Current builds also provide compatibility routes for history services. |
| The user's PDS & `#atproto_spaces` (`atproto-spacesd`) | Publishes the account's chat devices, delivery-service declaration, and `blue.catbird.partridge.mailboxKeys`, and hosts the account's personal mailbox Space plus owner-authority conversation shards (`at:space/{writerDid}/blue.catbird.partridge.conversation/{id}-{gen}`, `CB-45`–`CB-46`). |
| `labyrinth-witness` (`#labyrinth_witness`) & `labyrinth-recovery` (`#labyrinth_recovery`) | Standalone history transparency witness (monotonic `EpochPublic` head chain + `RecoveryCustodianBinding`, `CB-47`) and standalone rate-limited, hybrid-PQ-sealed v3 recovery-share custodian (`CB-48`). |
| [Labyrinth (`blue.catbird.partridge.*`)](https://joshlacal.github.io/labyrinth/) | Sans-I/O encrypted, recoverable message history and the owner-approved Circle member list (`CircleOwnerState`) stored in AT Protocol Spaces (currently in the `labyrinth` crate/repo; wire namespace `blue.catbird.partridge.*`). |
| [`CatbirdMLSCore`](https://github.com/joshlacal/CatbirdMLSCore) | The Swift package (`CatbirdMLSFFI` `v1.5.48`, `Petrel`, `PetrelCatbird`, `CatbirdNetGuard`) that ships the compiled library and Swift wrappers for Catbird's Apple apps. |
| `catbird-mls-web` | The browser `wasm32` facade, `WasmMlsClient`, backed by an encrypted OPFS SQLite VFS in a dedicated Web Worker. |

## Sources

In the Catbird+Petrel workspace, `docs/mls-v2/CHAT_PROTOCOL.md` describes the current `blue.catbird.chat.*` protocol. The workspace’s `docs/INVARIANTS.md` defines the numbered safety rules that appear in code comments and tests. For a standalone checkout, see the [invariant summary](reference/invariants.md).

## Reporting a vulnerability

Report privately through [GitHub's private vulnerability reporting](https://github.com/joshlacal/catbird-mls/security/advisories/new) or by email to `security@catbird.blue`. Do not open a public issue. See [`SECURITY.md`](https://github.com/joshlacal/catbird-mls/blob/main/SECURITY.md).

## License

Dual-licensed under MIT or Apache-2.0, at your option.
