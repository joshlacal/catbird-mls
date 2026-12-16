# Security model

This page says what Catbird's encrypted chat is meant to protect, against whom, what it leaves visible, and where the known gaps are. It covers the live client (`CatbirdMlsClient`). History backup (`blue.catbird.partridge.*`) has its own security model in the [Labyrinth book](https://joshlacal.github.io/labyrinth/overview/security-model.html).

> Nothing here has been independently audited. The properties below are design goals that the code implements and exercises through unit, simulation, property, fuzz, and Kani/Miri verification suites.

## Goals

1. **Confidential messages.** Only the devices in a conversation's MLS group can read its messages. Servers relay and store ciphertext they cannot open.
2. **Forward secrecy and post-compromise security**, as MLS provides them: old epoch keys are deleted, and a member that updates its keys heals after a compromise.
3. **Post-quantum confidentiality.** The ciphersuite (`0x0010`, `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) uses hybrid `ML-KEM-768 + X25519` key encapsulation, so recorded traffic stays confidential against a future quantum computer (`I16`). Signatures (Ed25519 and P-256) are not post-quantum; they authenticate online delivery and already-verified transcripts.
4. **Authentic senders.** Every message is signed by the sender's device, and every device key must match a device the account published on its own PDS (`I4`).
5. **One agreed order & offline receipt survival.** The sequencer signs an `I13` receipt (`{sequencerDid}#mls-receipt-N`) for every entry, clients accept an entry only with a valid receipt, and archived epoch-scoped `SequencerReceiptKeyBinding` entries (`CB-44`) preserve offline verification across sequencer rotations and admin-signed `generation+1` sequencer migrations (`P2-5a`).
6. **Decoupled, rollback-resistant recoverable history** through Partridge (`labyrinth` crate, `CB-44`–`CB-48`), with separate witness and recovery services where configured, `0xFF02` MLS leaf extensions enforcing Partridge epoch rollback floors, v6 MLS-bound `AES-256-DNDK-GCM` archive AAD, and explicit Hard Shred (`Workstream D`).

## Who we defend against

| Adversary | Assumed able to | Answer |
|---|---|---|
| **The delivery service** (`mls-ds`, home or sequencer) | read everything it stores and relays, drop or delay requests, sign receipts | It does not hold MLS group secrets, so it cannot read messages, titles, attachments, or archives. It cannot forge a message or a sender: each request is signed by the sending device, and each MLS message by the sender's leaf. It cannot add a device to a group, because Commits and Welcomes are checked by the members. If a sequencer fails or equivocates, admins can migrate the conversation to a new sequencer at `generation + 1` (`P2-5a`), and conflicting claims surface `SequencerEquivocationAlert`. |
| **Another delivery service** (federation) | relay for its own users, send anything | Entries relayed from another service are re-verified: device signature, sequencer receipt and the evidence it supplies. |
| **A PDS or directory witness** | serve a different or stale set of device or `mailboxKeys` records | Device keys for other accounts require a repository CAR proof signed by the account's DID key with a monotonic revision floor (`I4`). History keys require `CompositeDirectory` agreement between the PDS and `#labyrinth_witness` (`CB-47`) **and** must satisfy the peer's MLS-signed `0xFF02` `PartridgeEpochFloorExt` floor (`Workstream D`). |
| **A removed member** | keep what it already had | It keeps the messages it already decrypted. After the Commit that removes it, it cannot derive later MLS epochs' keys or new Partridge MEKs. |
| **A network attacker** | read and modify traffic | Everything travels over TLS, and everything secret is MLS-encrypted or signed in addition. |
| **A future quantum computer** | break X25519 on recorded traffic | Hybrid `ML-KEM-768 + X25519` key exchange (`0x0010` in MLS; Hawk HPKE and `CPace + ML-KEM-768` in Partridge, `I16`). |

**Out of scope.** A compromised device that is still a member; malware on the user's phone; someone who controls the account itself (its DID and PDS) and enrolls a device of their own. On that last point: a new device for an existing account starts pending, and `mls-ds` requires an existing device to approve it, while dual-proof recovery anchors `recoveryChainProof` against a local pin or trusted MLS leaf.

## What is encrypted

| Data | Protection |
|---|---|
| Message content, reactions, edits, read receipts, replies | MLS application messages (`AES-128-GCM` under the `0x0010` group sender ratchet) |
| Group title, description and avatar pointer | `ChaCha20-Poly1305` under a key exported from the group's current epoch (`blue.catbird/group-metadata/v1`), re-encrypted each epoch |
| Avatar images and attachments | `AES-256-GCM` with a random key per file; the key travels inside an encrypted message |
| Welcomes | Hybrid PQ HPKE (`ML-KEM-768 + X25519`) encrypted to the joining device's KeyPackage |
| The local database | SQLCipher with a 32-byte key from the platform keychain (`sqlite3mc` ChaCha20 over OPFS on web) |
| Long-term history & control-seq markers | Partridge (`blue.catbird.partridge.*`): `Hawk HPKE` + key-committing `AES-256-DNDK-GCM` with v6 MLS-bound AAD, PADMÉ padding, and GGM `VaultKeyTable` explicit Hard Shred |

## What the delivery service can see

`mls-ds` is a public-state sequencing service: it sees the metadata it needs to order and deliver MLS entries, and can serve Partridge requests when selected as the fallback.

- **Membership.** Every conversation's member accounts and their roles, each member's devices and which leaf each device holds, and every change to them. Commits are sent as MLS *public* messages, so membership changes are visible to the service by design, and the ratchet tree in each GroupInfo names every leaf as `did#deviceId` (plus any leaf extensions such as `0xFF02`).
- **Senders and timing.** For each message: the sender's account and device, the exact time the service received it, the device's signed timestamp, and its sequence number.
- **Sizes.** Live MLS message ciphertext lengths. The live send path does **not** pad messages, so sizes are visible to within the cipher overhead (archived Partridge batches are PADMÉ-padded).
- **Delivery.** When each device acknowledged which entries.
- **Typing indicators.** Signed but not encrypted: the service sees who is typing in which conversation.
- **Welcomes.** Which device each Welcome is for.
- **Group metadata.** Who last changed the title, description or avatar, and the metadata version (not the content).
- **Relationships.** For requests between people who haven't talked before, the service checks Bluesky block relationships.
- **Push.** The app's push gateway receives, for each wake, the conversation, generation, sequence number and epoch, and the ciphertext itself when it is at most 2,200 bytes (`I12`). `mls-ds` itself holds no device push tokens.

Message ciphertext is deleted from the service once every recipient has acknowledged it and 72 hours have passed, and after 30 days in any case. Sequence numbers, signatures and receipts are kept.

## What a PDS and decoupled services can see

An account's PDS publishes its chat devices (`blue.catbird.chat.device`), device revocations, delivery-service choice, and `blue.catbird.partridge.mailboxKeys`. These are public. For what Space hosts (`#atproto_spaces`), `#labyrinth_witness`, and `#labyrinth_recovery` observe, see Labyrinth's [What the hosts can see](https://joshlacal.github.io/labyrinth/overview/security-model.html#what-the-hosts-can-see).

## Residual limitations

These are known and not yet solved.

- **No continuous cross-member gossip on the sequencer (split view).** A sequencer can be held to what it signed, and conflicting migration claims raise `SequencerEquivocationAlert` (`P2-5a`), but members do not continuously gossip every receipt out of band. A dishonest sequencer could withhold entries from some members or show different members different sequences until a Commit or out-of-band check exposes the divergence (`ForkDetected`).
- **Receipts don't cover every outer header.** The sequencer's receipt signs the conversation, group, epoch, entry, sender, archive commitment, sequence number and time. It does not sign the conversation generation (the client binds that locally and in v6 archive AAD), the request digest or the group state the sender claimed to be at.
- **Unsequenced push previews.** When the push extension cannot reach the delivery service, it may show a preview of an inline message after MLS decryption and sender checks pass but before any receipt is verified. Such a preview (`receipt_verified = false`) does not prove the sequencer accepted the message, and until the app syncs it could be replayed or reordered within the ratchet window. Apps must label these previews and roll back any durable write.
- **No live wire padding.** See above.
- **Trust in new MLS device keys rests on the account's PDS + existing-device approval.** A device key is accepted when the account's PDS publishes it under a valid repository signature. While Partridge epoch floors are cross-bound in MLS leaves via `0xFF02` and users can compare Partridge safety numbers, there is no out-of-band safety-number UI for live MLS leaf keys yet.
- **Resets start over.** When a group's state is lost or a sequencer is migrated (`P2-5a`), an admin reset starts `generation + 1` at epoch 0 with only the activating admin's leaf, and every other member rejoins through leaf recovery.
- **Not post-quantum authenticated.** Signatures are Ed25519 (MLS leaves, devices, Space capability proofs, witness co-signatures) and P-256 (sequencer receipts and Space authority tokens).
- **History backup** has its own limits, listed in the [Labyrinth book](https://joshlacal.github.io/labyrinth/overview/security-model.html#residual-limitations).
