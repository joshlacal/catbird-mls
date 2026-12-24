# Identity, devices and KeyPackages

## Accounts and devices

An **account** is an AT Protocol identity (a DID). Each install of Catbird is a **device** of that account, with a UUIDv4 device ID chosen by the client. An account can have up to 20 devices.

Each device has one long-term **Ed25519 signing key**, generated on the device. The same key:

- signs the device's MLS leaf (its MLS credential is a `BasicCredential` whose identity is `did#deviceId`);
- signs every request the device sends to the delivery service;
- is the device's *chat key* (*transport key*) in Partridge (`labyrinth`).

The key's ID is the base64url SHA-256 of its public key. The private key is stored in the encrypted local database and in the platform keychain.

## Enrollment

`enroll_device` registers a device. It:

1. checks that the app was granted the AT Protocol OAuth scopes chat and Partridge backup need (`blue.catbird.partridge.*` Spaces, `blue.catbird.partridge.mailboxKeys`, and `blue.catbird.chat.device`);
2. generates the signing key;
3. publishes the device on the account's PDS as `blue.catbird.chat.device/{deviceId}`, and the account's choice of delivery service as `blue.catbird.chat.declaration/self`, both create-only;
4. enrolls the device with the delivery service in a request signed by the new key, carrying its first KeyPackages;
5. sets up the device's Partridge history backup (publishing `blue.catbird.partridge.mailboxKeys` on the PDS and anchoring the epoch head on `#labyrinth_witness`).

The first device of an account is active at once. A later device starts **pending approval**: an existing active device must approve it (`approve_device`, optionally paired with post-OAuth stateless QR Partridge handoff or 6-digit OTC pairing). If every other device is lost, recovery is possible after a visible notice has stood for at least 72 hours and no other device has been active.

## Checking that a device belongs to an account (`I4`)

Before a client trusts any MLS leaf (a message sender, a Commit's author, a member being added, the sender of a Welcome), it checks that the leaf's signature key is one the account published on its own PDS:

- The client lists the account's `blue.catbird.chat.device` records. For another account's records it requires a repository proof (a CAR file verified against the account's DID-document key) and keeps a revision floor, so an older copy of the repository can't be replayed.
- The leaf's key must equal a published device key, and the device ID must match.
- An account with no valid device records is an error, not "trust anything".
- For an application message, the MLS sender's credential must also match the account and device that signed the outer request.

## Revocation and dormancy

`revoke_device` is signed by the device itself or another active device of the account. The delivery service records the revocation and marks the device's KeyPackages unusable; the client publishes `blue.catbird.chat.deviceRevocation` on the PDS. The device's leaves are then removed from its groups by Commits. Revoking a device also rotates the account's Partridge mailbox epoch (`CB-11`) and revokes its Space credentials.

Removing a device also changes the backup keys and replaces the recovery code and passkey. The device revocation is published first, so peers stop trusting the device even if the key change fails. The old code and passkey keep working until the new keys are stored. An interrupted key change is saved: retrying the removal, creating a recovery code or passkey, or a later `flush_labyrinth_queue` finishes it. When the flush finishes it, `recovery_needs_attention` is set, because nobody has seen the replacement code.

A device that has been inactive for 60 days is treated as dormant: it no longer holds back message deletion on the server (see [Messages](messages.md)).

## KeyPackages

KeyPackages let others add a device to a group while it is offline.

- **Lifetime:** 29 days. The server rejects lifetimes over 30 days and one hour.
- **Supply.** The native client sends two ordinary KeyPackages with enrollment and requests 16 more immediately afterward. During full sync, it tops up toward 20 when fewer than eight remain. It periodically checks the delivery service’s count to account for expiration. Apps can also call `replenish_key_packages(count)` for a batch of 1 to 32.
- **Use:** the delivery service reserves one KeyPackage per device when a member is to be added, and expires the matching Welcome when that KeyPackage expires.
- **No last-resort KeyPackages.** The live client rejects them.

Requests from people who haven't talked before use a separate set of longer-lived KeyPackages published with `publishDirectRequestKeys`.

## Capabilities and leaf extensions (`0xFF02`)

Every leaf advertises MLS 1.0, the single hybrid PQ ciphersuite `0x0010` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`), basic credentials, and — when Partridge history backup is active — private leaf extension **`0xFF02`** (`PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE` / `PartridgeEpochFloorExt`, `Workstream D`). Extension `0xFF02` binds the member's monotonic Partridge epoch floor, genesis ID, and `pk_hash` into its MLS-signed `LeafNode` so peers enforce an MLS-tree-authenticated rollback floor against stale directory views. The live path uses no GroupContext extensions. The core protocol profile requires the ratchet tree and external public key in GroupInfo; a recovery Welcome may also carry a private GroupInfo roster attestation (`0xFF01`) signed by the fulfilling member. Protocol policy forbids external commits (`I3`).
