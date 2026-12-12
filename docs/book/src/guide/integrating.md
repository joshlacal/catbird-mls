# Integrating the client

This walks through what an app does with `CatbirdMlsClient`, in the order Catbird's apps do it. Names are the Rust/UniFFI names; Swift renders them in camelCase (`enroll_device` is `enrollDevice`). Catbird's Swift wrapper, `MLSClientCoordinator` in [CatbirdMLSCore](swift-package.md), is the reference integration.

## 1. Implement the platform traits

The client reaches the platform only through these traits (see [Platform traits](platform-traits.md)):

- `PlatformKeyStore`: the database key and the device signing key, in the Keychain or Keystore.
- `PlatformTransport`: HTTP requests (authenticated with the account's AT Protocol OAuth session) and the realtime stream.
- `PlatformChangeObserver` (optional): change notifications for the UI.

The client calls them synchronously from its own threads. Keep them fast and never call back into the client from inside them.

## 2. Open the client

```swift
let config = CatbirdMlsClientConfig(
    storageRoot: appGroupContainerPath,
    accountDid: did,
    deviceId: deviceUUID,          // UUIDv4, stable for this install
    homeDsDid: homeDsDid,
    homeDsEndpoint: homeDsURL,
    pdsEndpoint: pdsURL
)
let client = try CatbirdMlsClient.open(config: config, keystore: keyStore,
                                       transport: transport, observer: observer)
```

On iOS, `storageRoot` must be the App Group container the Notification Service Extension shares. Open the client off the main thread, since it opens the database and touches the keychain.

## 3. Enroll the device

```swift
let status = try client.checkSpacesEligibility(grantedOauthScopes: scopes)
if status.eligible {
    _ = try client.enrollDevice(grantedOauthScopes: scopes)
}
```

`enroll_device` is idempotent. It needs the OAuth scopes for Spaces, `blue.catbird.chat.device`, `blue.catbird.chat.deviceRevocation` and `blue.catbird.labyrinth.mailboxKeys`; `MLSAppGroupStorage.requiredSpacesScopes` in CatbirdMLSCore lists them. On a second device, `is_device_pending_approval()` is true until another device calls `approve_device`.

The native client replenishes ordinary KeyPackages at enrollment and during sync. For push notifications, build and send the registration with `build_signed_push_gateway_registration`.

## 4. Conversations and messages

```swift
let convo = try client.createGroup(conversationId: UUID().uuidString.lowercased(),
                                   sequencerDid: homeDsDid,
                                   memberDids: members, title: "Trip", description: nil)
let row = try client.sendMessage(conversationId: convo.conversationId,
                                 messageId: UUID().uuidString.lowercased(), text: "hi")
```

Conversation and message IDs must be UUIDv4. If `create_group` throws `GroupCreationPending` or `GroupCreationNeedsUserAction`, keep the conversation ID. On restart, `pending_group_creations()` lists the journaled operations. Inspect `pending_group_creation_status` for one conversation before retrying or cancelling it. When the service rate-limits creation, the SDK records the delay and defers further attempts.

## 5. Receive

Call `sync()` whenever there may be new entries: when the realtime stream delivers, on a push wake, on `resume_from_background`, and on `handle_darwin_push_wakeup` (after the extension committed). Then read with `list_conversations`, `list_messages` and `list_requests`, or react to `PlatformChangeEvent`s. `sync()` can throw `SyncIncomplete`, which reports how many entries were applied and which failed; call it again later.

## 6. Flush the history archive

```swift
_ = try client.flushLabyrinthQueue()
```

Nothing is written to the archive on the send path itself. Call this after sending and syncing, and before the app is suspended.

## 7. Push extension

In the Notification Service Extension, do not open a client. Call the free function:

```swift
let preview = try processPushNotification(storageRoot: root, accountDidHash: hash,
                                          keystore: pushKeyStore, transport: fetchTransport,
                                          wake: wake)
```

Show `preview`. If `preview.receiptVerified` is false, label it as unconfirmed (see [Local storage and push](../overview/storage-and-push.md)). The extension posts `blue.catbird.mls.nseDidCommit`; when the app receives it, call `handle_darwin_push_wakeup()`.

## 8. Background, sign-out, deletion

- `prepare_for_background()` before suspension; `resume_from_background()` on return.
- Signing out keeps this device's chat identity. Call `prepare_for_background()` and drop the client: the database, its keys and the device's enrolment stay, so the device keeps receiving messages and signing back in opens the same client. The database is only as protected as the keychain or keystore entries that hold its key, so choose their accessibility class with that in mind.
- Erasing chats from the device is a separate, explicit choice (selling or handing off the phone, removing the account). Call `retire_current_device()`. It leaves the device's conversations, publishes its revocation and revokes it on the delivery service, all best effort, then calls `sign_out_and_wipe()` itself to delete local state and keys. A revocation that fails is logged, not returned, so other members may keep encrypting to the retired device until its removal reaches them.
- `delete_account_data()` deletes the account: it publishes this device's revocation on the PDS, purges the account's history mailbox and its delivery-service state, then wipes local state. It keeps retry state, so an interrupted deletion can be resumed by calling it again.
