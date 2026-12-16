// Lane S5: Swift/UniFFI Differential Trace Driver.
//
// Compiled directly against `CatbirdMLS.swift` + `CatbirdMLSFFI.modulemap` and
// linked against `libcatbird_mls.dylib` via `swiftc`. Executes deterministic JSON
// traces across the real UniFFI boundary and writes canonical `TraceOutcome`
// JSON lines for bit-for-bit comparison against Pure Rust (`ffi_trace_runner`).

import Foundation

struct DiffTrace: Codable {
    let trace_id: UInt64
    let seed: UInt64
    let account_did: String
    let web_did_mixed: String
    let invalid_did: String
    let invite_link_id: String
    let invite_secret_hex: String
    let invite_sequencer_did: String
    let invite_url: String
    let invite_fragment: String
    let spaces_input: SpacesInputTrace
    let client_device_id: String
    let push_fixture: PushFixtureTrace
    let owner_state: OwnerStateTrace
    let circles: CirclesTrace
}

struct SpacesInputTrace: Codable {
    let account_did: String
    let pds_endpoint: String
    let pds_supports_spaces: Bool
    let granted_oauth_scopes: [String]
}

struct PushFixtureTrace: Codable {
    let owner_did: String
    let sender_did: String
    let sender_device_id: String
    let sender_pub_b64: String
    let account_did_hash: String
    let db_key_hex: String
    let db_b64: String
    let conversation_id: String
    let group_id_hex: String
    let expected_epoch: UInt64
    let message_id: String
    let entry_seq: Int64
    let fetch_required: Bool
    let inline_ciphertext_b64: String?
    let fetched_entries: [FetchedEntryTrace]
    let expected_body: String
}

struct FetchedEntryTrace: Codable {
    let entry_id: String
    let seq: Int64
    let epoch: Int64
    let entry_kind: String
    let sender_did: String
    let mls_bytes_b64: String
    let signed_request_b64: String?
    let sequencer_receipt_b64: String?
}

struct OwnerStateTrace: Codable {
    let circle_id: String
    let space_uri: String
    let member_did: String
    let carol_did: String
    let v1_updated_at: String
    let v2_updated_at: String
    let v3_updated_at: String
    let rotate_acl: Bool
}

struct CirclesTrace: Codable {
    let owner_did: String
    let member_did: String
    let owner_device_id: String
    let member_device_id: String
    let circle_id: String
    let space_uri: String
    let circle_key_hex: String
    let post_uri: String
    let created_at: String
    let post_text: String
}

struct TraceOutcome: Codable {
    let trace_id: UInt64
    let did_hash_plc: String
    let did_hash_web: String
    let invalid_did_rejected: Bool
    let invite_url_parsed: ParsedInviteOutcome
    let invite_fragment_parsed: ParsedInviteOutcome
    let spaces_eligible: Bool
    let spaces_reason: String
    let spaces_missing_count: Int
    let lifecycle: LifecycleOutcome
    let push_0x0010: PushOutcome
    let crdt_owner_state: OwnerStateOutcome
    let circles: CirclesOutcome
}

struct ParsedInviteOutcome: Codable {
    let invite_link_id: String
    let sequencer_did: String
    let canonical_url: String
}

struct LifecycleOutcome: Codable {
    let account_did_hash: String
    let bg_handle_closed: Bool
    let is_closed_after_bg: Bool
    let is_closed_after_resume: Bool
    let wakeup_ok: Bool
}

struct PushOutcome: Codable {
    let message_id: String
    let conversation_id: String
    let group_id_hex: String
    let sender_did: String
    let body: String
    let epoch: Int64
    let seq: Int64
    let darwin_notification_name: String
}

struct OwnerStateOutcome: Codable {
    let circle_id: String
    let space_uri: String
    let current_key_version: UInt64
    let joined_at_version_json: String
    let pending_ops_json: String
    let updated_at: String
}

struct CirclesOutcome: Codable {
    let wrapped_rkey: String
    let excluded_count: Int
    let opened_circle_key_hex: String
    let opened_circle_id: String
    let opened_key_version: UInt64
    let derived_post_key_hex: String
    let decrypted_post_text: String
    let decrypted_created_at: String
}

func hexEncode(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func hexDecode(_ hex: String) -> Data {
    var out = Data(capacity: hex.count / 2)
    var idx = hex.startIndex
    while idx < hex.endIndex {
        let next = hex.index(idx, offsetBy: 2)
        let byte = UInt8(hex[idx..<next], radix: 16)!
        out.append(byte)
        idx = next
    }
    return out
}

final class MemPlatformKeyStore: PlatformKeyStore {
    private let lock = NSLock()
    private var entries: [String: Data] = [:]

    func seedDbKey(accountDidHash: String, key: Data) {
        lock.lock()
        entries["db:\(accountDidHash)"] = key
        lock.unlock()
    }

    func loadOrCreateDbKey(accountDidHash: String) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        let k = "db:\(accountDidHash)"
        if let existing = entries[k] {
            return existing
        }
        let fresh = Data(repeating: 0x5A, count: 32)
        entries[k] = fresh
        return fresh
    }

    func loadSignatureKeypair(keyId: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return entries[keyId]
    }

    func storeSignatureKeypair(keyId: String, keypairBytes: Data) throws {
        lock.lock()
        entries[keyId] = keypairBytes
        lock.unlock()
    }

    func deleteAccountKeys(accountDidHash: String) throws {
        lock.lock()
        entries = entries.filter { !$0.key.contains(accountDidHash) }
        lock.unlock()
    }

    func loadCachedChatDpopToken(accountDidHash: String) throws -> String? {
        return nil
    }

    func storeCachedChatDpopToken(accountDidHash: String, token: String, expiresAtMs: Int64) throws {
    }
}

final class TracePushKeystoreImpl: PushKeystore {
    private let expectedHash: String
    private let dbKey: Data
    private let token: String?

    init(expectedHash: String, dbKey: Data, token: String?) {
        self.expectedHash = expectedHash
        self.dbKey = dbKey
        self.token = token
    }

    func loadDbKey(accountDidHash: String) throws -> Data {
        if accountDidHash == expectedHash {
            return dbKey
        }
        throw MlsError.InvalidInput(message: "unexpected account_did_hash")
    }

    func loadSignatureKeypair(keyId: String) throws -> Data? {
        return nil
    }

    func loadCachedChatDpopToken(accountDidHash: String) throws -> String? {
        return token
    }
}

final class TracePushTransportImpl: PushFetchTransport {
    private let entries: [FetchedPushEntry]
    private let senderKey: AuthorizedPeerDeviceKey

    init(entries: [FetchedPushEntry], senderKey: AuthorizedPeerDeviceKey) {
        self.entries = entries
        self.senderKey = senderKey
    }

    func fetchMissingEntries(canonicalQuery: String, readHeaders: [PlatformHttpHeader], chatDpopToken: String) throws -> PushFetchBundle {
        return PushFetchBundle(
            entries: entries,
            metadataSnapshot: nil,
            authorizedDeviceKeys: [senderKey]
        )
    }

    func getAuthorizedDeviceKeys(did: String, chatDpopToken: String?) throws -> [AuthorizedPeerDeviceKey] {
        if did == senderKey.did {
            return [senderKey]
        }
        return []
    }
}

final class LifecycleDummyTransport: PlatformTransport {
    func executeHttp(request: PlatformHttpRequest) throws -> PlatformHttpResponse {
        let bodyStr: String
        if request.url.contains("getConversations") || request.url.contains("listConversations") {
            bodyStr = "{\"conversations\":[]}"
        } else {
            bodyStr = "{\"ok\":true}"
        }
        return PlatformHttpResponse(status: 200, headers: [], body: Data(bodyStr.utf8))
    }

    func connectRealtimeStream(homeDsEndpoint: String, cursorSeq: Int64?) throws {}
    func disconnectRealtimeStream() throws {}
}

struct ProxyHttpIn: Encodable {
    let trace_id: UInt64
    let account_did: String
    let method: String
    let url: String
    let headers: [[String]]
    let body_b64: String?
}

struct ProxyHttpOut: Decodable {
    let status: UInt16
    let headers: [[String]]
    let body_b64: String
}

final class ProxyPlatformTransport: PlatformTransport {
    private let proxyBaseUrl: String
    private let traceId: UInt64
    private let accountDid: String
    private let session: URLSession

    init(proxyBaseUrl: String, traceId: UInt64, accountDid: String) {
        self.proxyBaseUrl = proxyBaseUrl
        self.traceId = traceId
        self.accountDid = accountDid
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 30
        self.session = URLSession(configuration: cfg)
    }

    func executeHttp(request: PlatformHttpRequest) throws -> PlatformHttpResponse {
        let payload = ProxyHttpIn(
            trace_id: traceId,
            account_did: accountDid,
            method: request.method,
            url: request.url,
            headers: request.headers.map { [$0.name, $0.value] },
            body_b64: request.body?.base64EncodedString()
        )
        let url = URL(string: "\(proxyBaseUrl)/xrpc-proxy")!
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(payload)

        let sem = DispatchSemaphore(value: 0)
        var outData: Data?
        var outErr: Error?
        session.dataTask(with: req) { data, _, err in
            outData = data
            outErr = err
            sem.signal()
        }.resume()
        sem.wait()

        if let err = outErr {
            throw MlsError.InvalidInput(message: "proxy http failed: \(err)")
        }
        guard let data = outData else {
            throw MlsError.InvalidInput(message: "proxy empty response")
        }
        let decoded = try JSONDecoder().decode(ProxyHttpOut.self, from: data)
        let hdrs = decoded.headers.map { PlatformHttpHeader(name: $0[0], value: $0[1]) }
        let body = Data(base64Encoded: decoded.body_b64) ?? Data()
        return PlatformHttpResponse(status: decoded.status, headers: hdrs, body: body)
    }

    func connectRealtimeStream(homeDsEndpoint: String, cursorSeq: Int64?) throws {}
    func disconnectRealtimeStream() throws {}
}

func fetchMailboxKeysJson(proxyBaseUrl: String, traceId: UInt64, did: String) throws -> String {
    let encodedDid = did.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? did
    let url = URL(string: "\(proxyBaseUrl)/mailbox-keys?trace_id=\(traceId)&did=\(encodedDid)")!
    let sem = DispatchSemaphore(value: 0)
    var outData: Data?
    var outErr: Error?
    URLSession.shared.dataTask(with: url) { data, _, err in
        outData = data
        outErr = err
        sem.signal()
    }.resume()
    sem.wait()
    if let err = outErr {
        throw err
    }
    return String(data: outData!, encoding: .utf8)!
}

let requiredScopes: [String] = [
    "atproto",
    "blob:*/*",
    "repo:blue.catbird.partridge.mailboxKeys",
    "repo:blue.catbird.chat.device?action=create",
    "repo:blue.catbird.chat.deviceRevocation?action=create",
    "space:blue.catbird.partridge.mailbox?action=create&action=delete&action=read&action=update&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.circleOwnerState&collection=blue.catbird.partridge.device&collection=blue.catbird.partridge.epoch&collection=blue.catbird.partridge.epochMember&collection=blue.catbird.partridge.inviteLinkSecret&collection=blue.catbird.partridge.otcSession&collection=blue.catbird.partridge.ownerBatch&collection=blue.catbird.partridge.readState&collection=blue.catbird.partridge.virtualDevice&manage=create&manage=delete",
    "space:blue.catbird.partridge.conversation?action=create&action=delete&action=read&action=update&authority=*&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.authorRedaction&collection=blue.catbird.partridge.batch&collection=blue.catbird.partridge.mek",
]

func runTrace(_ trace: DiffTrace, proxyBaseUrl: String) throws -> TraceOutcome {
    let dsDid = "did:web:ds.circles.test"
    let dsUrl = "https://ds.circles.test"
    let pdsUrl = "https://pds.circles.test"

    let fm = FileManager.default
    let tmpRoot = fm.temporaryDirectory.appendingPathComponent("catbird-s5-swift-\(trace.trace_id)-\(ProcessInfo.processInfo.processIdentifier)")
    try fm.createDirectory(at: tmpRoot, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: tmpRoot) }

    // 1. DID hashing
    let didHashPlc = try accountDidHashHex(accountDid: trace.account_did)
    let didHashWeb = try accountDidHashHex(accountDid: trace.web_did_mixed)
    var invalidDidRejected = false
    do {
        _ = try accountDidHashHex(accountDid: trace.invalid_did)
    } catch {
        invalidDidRejected = true
    }

    // 2. Invite link parsing
    let u = try parseInviteLinkUrl(rawUrlOrFragment: trace.invite_url)
    let f = try parseInviteLinkUrl(rawUrlOrFragment: trace.invite_fragment)

    // 3. Spaces eligibility
    let sp = evaluateSpacesEligibility(input: SpacesEligibilityInput(
        accountDid: trace.spaces_input.account_did,
        pdsEndpoint: trace.spaces_input.pds_endpoint,
        pdsSupportsSpaces: trace.spaces_input.pds_supports_spaces,
        grantedOauthScopes: trace.spaces_input.granted_oauth_scopes
    ))
    let spacesReason: String
    let spacesMissingCount: Int
    switch sp.reason {
    case .available:
        spacesReason = "Available"
        spacesMissingCount = 0
    case .pdsDoesNotSupportSpaces:
        spacesReason = "PdsDoesNotSupportSpaces"
        spacesMissingCount = 0
    case .missingOAuthScopes(let missing):
        spacesReason = "MissingOAuthScopes"
        spacesMissingCount = missing.count
    }

    // 4. CatbirdMlsClient SQLCipher lifecycle
    let lcRoot = tmpRoot.appendingPathComponent("lifecycle")
    try fm.createDirectory(at: lcRoot, withIntermediateDirectories: true)
    let lcClient = try CatbirdMlsClient.open(
        config: CatbirdMlsClientConfig(
            storageRoot: lcRoot.path,
            accountDid: trace.account_did,
            deviceId: trace.client_device_id,
            homeDsDid: dsDid,
            homeDsEndpoint: dsUrl,
            pdsEndpoint: pdsUrl
        ),
        keystore: MemPlatformKeyStore(),
        transport: LifecycleDummyTransport(),
        observer: nil
    )
    let lcHash = lcClient.accountDidHash()
    let bg = try lcClient.prepareForBackground()
    let closedAfterBg = lcClient.isHandleClosed()
    try lcClient.resumeFromBackground()
    let closedAfterResume = lcClient.isHandleClosed()
    var wakeupOk = false
    do {
        try lcClient.handleDarwinPushWakeup()
        wakeupOk = true
    } catch {
        wakeupOk = false
    }

    // 5. 0x0010 MLS push/group transitions
    let pushRoot = tmpRoot.appendingPathComponent("push")
    let pushDbDir = pushRoot.appendingPathComponent("catbird-mls")
    try fm.createDirectory(at: pushDbDir, withIntermediateDirectories: true)
    let dbData = Data(base64Encoded: trace.push_fixture.db_b64)!
    try dbData.write(to: pushDbDir.appendingPathComponent("\(trace.push_fixture.account_did_hash).db"))
    let pushDbKey = hexDecode(trace.push_fixture.db_key_hex)

    let pushKs = TracePushKeystoreImpl(
        expectedHash: trace.push_fixture.account_did_hash,
        dbKey: pushDbKey,
        token: trace.push_fixture.fetch_required ? "diff-dpop-token" : nil
    )
    let pushTransport: PushFetchTransport?
    if trace.push_fixture.fetch_required {
        let entries = trace.push_fixture.fetched_entries.map { e in
            FetchedPushEntry(
                entryId: e.entry_id,
                seq: e.seq,
                epoch: e.epoch,
                entryKind: e.entry_kind,
                senderDid: e.sender_did,
                mlsBytes: Data(base64Encoded: e.mls_bytes_b64)!,
                signedRequest: e.signed_request_b64.flatMap { Data(base64Encoded: $0) },
                sequencerReceipt: e.sequencer_receipt_b64.flatMap { Data(base64Encoded: $0) }
            )
        }
        let senderKey = AuthorizedPeerDeviceKey(
            did: trace.push_fixture.sender_did,
            deviceId: trace.push_fixture.sender_device_id,
            signaturePublicKey: Data(base64Encoded: trace.push_fixture.sender_pub_b64)!
        )
        pushTransport = TracePushTransportImpl(entries: entries, senderKey: senderKey)
    } else {
        pushTransport = nil
    }
    let wake = PushWakePayload(
        kind: "application_message",
        conversationId: trace.push_fixture.conversation_id,
        generation: 0,
        entrySeq: trace.push_fixture.entry_seq,
        messageId: trace.push_fixture.message_id,
        recipientAccountHash: trace.push_fixture.account_did_hash,
        fetchRequired: trace.push_fixture.fetch_required,
        senderDid: trace.push_fixture.sender_did,
        inlineCiphertext: trace.push_fixture.inline_ciphertext_b64.flatMap { Data(base64Encoded: $0) }
    )
    let preview = try processPushNotification(
        storageRoot: pushRoot.path,
        accountDidHash: trace.push_fixture.account_did_hash,
        keystore: pushKs,
        transport: pushTransport,
        wake: wake
    )

    let pushClientKs = MemPlatformKeyStore()
    pushClientKs.seedDbKey(accountDidHash: trace.push_fixture.account_did_hash, key: pushDbKey)
    let pushClient = try CatbirdMlsClient.open(
        config: CatbirdMlsClientConfig(
            storageRoot: pushRoot.path,
            accountDid: trace.push_fixture.owner_did,
            deviceId: trace.client_device_id,
            homeDsDid: dsDid,
            homeDsEndpoint: dsUrl,
            pdsEndpoint: pdsUrl
        ),
        keystore: pushClientKs,
        transport: LifecycleDummyTransport(),
        observer: nil
    )
    let convos = try pushClient.listConversations(beforeUpdatedMs: nil, limit: 10)
    let convo = convos.first { $0.conversationId == trace.push_fixture.conversation_id }!
    let groupIdHex = hexEncode(convo.groupId)

    // 6 & 7. CircleOwnerState CRDT merges + Circles wrap/open + post seal/open
    let ownerRoot = tmpRoot.appendingPathComponent("c-owner")
    let memberRoot = tmpRoot.appendingPathComponent("c-member")
    try fm.createDirectory(at: ownerRoot, withIntermediateDirectories: true)
    try fm.createDirectory(at: memberRoot, withIntermediateDirectories: true)

    let owner = try CatbirdMlsClient.open(
        config: CatbirdMlsClientConfig(
            storageRoot: ownerRoot.path,
            accountDid: trace.circles.owner_did,
            deviceId: trace.circles.owner_device_id,
            homeDsDid: dsDid,
            homeDsEndpoint: dsUrl,
            pdsEndpoint: pdsUrl
        ),
        keystore: MemPlatformKeyStore(),
        transport: ProxyPlatformTransport(proxyBaseUrl: proxyBaseUrl, traceId: trace.trace_id, accountDid: trace.circles.owner_did),
        observer: nil
    )
    let member = try CatbirdMlsClient.open(
        config: CatbirdMlsClientConfig(
            storageRoot: memberRoot.path,
            accountDid: trace.circles.member_did,
            deviceId: trace.circles.member_device_id,
            homeDsDid: dsDid,
            homeDsEndpoint: dsUrl,
            pdsEndpoint: pdsUrl
        ),
        keystore: MemPlatformKeyStore(),
        transport: ProxyPlatformTransport(proxyBaseUrl: proxyBaseUrl, traceId: trace.trace_id, accountDid: trace.circles.member_did),
        observer: nil
    )

    _ = try owner.enrollDevice(grantedOauthScopes: requiredScopes)
    _ = try owner.setupRecoveryCode()
    _ = try member.enrollDevice(grantedOauthScopes: requiredScopes)
    _ = try member.setupRecoveryCode()

    let dummyKey = member.circleKeyGenerate()
    _ = try member.circleKeyWrap(
        req: CircleKeyWrapRequest(
            circleId: "3kinit0000001",
            keyVersion: 1,
            spaceUri: "at://\(trace.circles.member_did)/blue.catbird.circle.encrypted/3kinit",
            reason: "created",
            memberDids: [],
            createdAt: trace.circles.created_at
        ),
        circleKey: dummyKey
    )

    let joinedInitData = try JSONSerialization.data(
        withJSONObject: [trace.owner_state.member_did: 1, trace.owner_state.carol_did: 1],
        options: [.sortedKeys, .withoutEscapingSlashes]
    )
    let initDto = CircleOwnerStateDto(
        circleId: trace.owner_state.circle_id,
        spaceUri: trace.owner_state.space_uri,
        currentKeyVersion: 1,
        joinedAtVersionJson: String(data: joinedInitData, encoding: .utf8)!,
        pendingOpsJson: "{}",
        updatedAt: trace.owner_state.v1_updated_at,
        recordCid: nil
    )
    _ = try owner.putCircleOwnerState(state: initDto, swapRecordCid: nil)

    let aclKey = "__acl__:\(trace.owner_state.member_did)"
    let aclVal = trace.owner_state.rotate_acl ? "aclRemovePending:rotated" : "aclRemovePending"
    let aclVerKey = "__acl_ver__:\(trace.owner_state.member_did)"
    let merge1Joined = String(data: try JSONSerialization.data(withJSONObject: [trace.owner_state.carol_did: 2], options: [.sortedKeys, .withoutEscapingSlashes]), encoding: .utf8)!
    let merge1Ops = String(data: try JSONSerialization.data(withJSONObject: [aclKey: aclVal, aclVerKey: "2"], options: [.sortedKeys, .withoutEscapingSlashes]), encoding: .utf8)!
    _ = try owner.mergeCircleOwnerState(update: CircleOwnerStateDto(
        circleId: trace.owner_state.circle_id,
        spaceUri: trace.owner_state.space_uri,
        currentKeyVersion: 2,
        joinedAtVersionJson: merge1Joined,
        pendingOpsJson: merge1Ops,
        updatedAt: trace.owner_state.v2_updated_at,
        recordCid: nil
    ))

    let merge2Joined = String(data: try JSONSerialization.data(withJSONObject: [trace.owner_state.member_did: 1, trace.owner_state.carol_did: 3], options: [.sortedKeys, .withoutEscapingSlashes]), encoding: .utf8)!
    let finalState = try owner.mergeCircleOwnerState(update: CircleOwnerStateDto(
        circleId: trace.owner_state.circle_id,
        spaceUri: trace.owner_state.space_uri,
        currentKeyVersion: 3,
        joinedAtVersionJson: merge2Joined,
        pendingOpsJson: "{}",
        updatedAt: trace.owner_state.v3_updated_at,
        recordCid: nil
    ))

    let circleKey = hexDecode(trace.circles.circle_key_hex)
    let wrapped = try owner.circleKeyWrap(
        req: CircleKeyWrapRequest(
            circleId: trace.circles.circle_id,
            keyVersion: 1,
            spaceUri: trace.circles.space_uri,
            reason: "created",
            memberDids: [trace.circles.member_did],
            createdAt: trace.circles.created_at
        ),
        circleKey: circleKey
    )
    let openedKey = try member.circleKeyOpen(
        recordJson: wrapped.recordJson,
        spaceUri: trace.circles.space_uri,
        ownerDid: trace.circles.owner_did
    )!

    let payloadObj: [String: Any] = [
        "post": [
            "$type": "app.bsky.feed.post",
            "text": trace.circles.post_text,
            "createdAt": trace.circles.created_at,
        ],
        "media": [],
        "created_at": trace.circles.created_at,
    ]
    let payloadData = try JSONSerialization.data(withJSONObject: payloadObj, options: [.sortedKeys, .withoutEscapingSlashes])
    let payloadJson = String(data: payloadData, encoding: .utf8)!
    let sealedPost = try owner.circlePostSeal(req: CirclePostSealRequest(
        circleId: trace.circles.circle_id,
        keyVersion: 1,
        circleKey: openedKey.circleKey,
        postUri: trace.circles.post_uri,
        authorDid: trace.circles.owner_did,
        createdAt: trace.circles.created_at,
        payloadJson: payloadJson,
        replyJson: nil,
        attachmentsJson: []
    ))
    let authorEpochJson = try fetchMailboxKeysJson(proxyBaseUrl: proxyBaseUrl, traceId: trace.trace_id, did: trace.circles.owner_did)
    let openedPostJson = try member.circlePostOpen(req: CirclePostOpenRequest(
        recordJson: sealedPost,
        postUri: trace.circles.post_uri,
        authorDid: trace.circles.owner_did,
        circleKey: openedKey.circleKey,
        authorEpochJson: authorEpochJson
    ))
    let openedPostObj = try JSONSerialization.jsonObject(with: Data(openedPostJson.utf8)) as! [String: Any]
    let openedPostInner = openedPostObj["post"] as! [String: Any]
    let decryptedPostText = openedPostInner["text"] as! String
    let decryptedCreatedAt = openedPostObj["created_at"] as! String

    let postKey = try owner.circlePostKey(
        circleKey: openedKey.circleKey,
        circleId: trace.circles.circle_id,
        postUri: trace.circles.post_uri
    )

    return TraceOutcome(
        trace_id: trace.trace_id,
        did_hash_plc: didHashPlc,
        did_hash_web: didHashWeb,
        invalid_did_rejected: invalidDidRejected,
        invite_url_parsed: ParsedInviteOutcome(
            invite_link_id: u.inviteLinkId,
            sequencer_did: u.sequencerDid,
            canonical_url: u.canonicalUrl
        ),
        invite_fragment_parsed: ParsedInviteOutcome(
            invite_link_id: f.inviteLinkId,
            sequencer_did: f.sequencerDid,
            canonical_url: f.canonicalUrl
        ),
        spaces_eligible: sp.eligible,
        spaces_reason: spacesReason,
        spaces_missing_count: spacesMissingCount,
        lifecycle: LifecycleOutcome(
            account_did_hash: lcHash,
            bg_handle_closed: bg.handleClosed,
            is_closed_after_bg: closedAfterBg,
            is_closed_after_resume: closedAfterResume,
            wakeup_ok: wakeupOk
        ),
        push_0x0010: PushOutcome(
            message_id: preview.messageId,
            conversation_id: preview.conversationId,
            group_id_hex: groupIdHex,
            sender_did: preview.senderDid,
            body: preview.body,
            epoch: preview.epoch,
            seq: preview.seq,
            darwin_notification_name: preview.darwinNotificationName
        ),
        crdt_owner_state: OwnerStateOutcome(
            circle_id: finalState.circleId,
            space_uri: finalState.spaceUri,
            current_key_version: finalState.currentKeyVersion,
            joined_at_version_json: finalState.joinedAtVersionJson,
            pending_ops_json: finalState.pendingOpsJson,
            updated_at: finalState.updatedAt
        ),
        circles: CirclesOutcome(
            wrapped_rkey: wrapped.rkey,
            excluded_count: wrapped.excludedDids.count,
            opened_circle_key_hex: hexEncode(openedKey.circleKey),
            opened_circle_id: openedKey.circleId,
            opened_key_version: openedKey.keyVersion,
            derived_post_key_hex: hexEncode(postKey),
            decrypted_post_text: decryptedPostText,
            decrypted_created_at: decryptedCreatedAt
        )
    )
}

@main
enum SwiftTraceDriver {
    static func main() throws {
        let args = CommandLine.arguments
        var tracesPath: String?
        var outPath: String?
        var proxyUrl: String?
        var i = 1
        while i < args.count {
            switch args[i] {
            case "--traces":
                tracesPath = args[i + 1]
                i += 2
            case "--out":
                outPath = args[i + 1]
                i += 2
            case "--proxy":
                proxyUrl = args[i + 1]
                i += 2
            default:
                fatalError("Unknown arg: \(args[i])")
            }
        }
        guard let tracesPath, let outPath, let proxyUrl else {
            fatalError("Usage: swift_trace_driver --traces <path> --out <path> --proxy <http://127.0.0.1:port>")
        }

        let raw = try String(contentsOfFile: tracesPath, encoding: .utf8)
        let lines = raw.split(separator: "\n", omittingEmptySubsequences: true)
        let decoder = JSONDecoder()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]

        var outLines: [String] = []
        outLines.reserveCapacity(lines.count)
        for line in lines {
            let trace = try decoder.decode(DiffTrace.self, from: Data(line.utf8))
            let outcome = try runTrace(trace, proxyBaseUrl: proxyUrl)
            let encoded = try encoder.encode(outcome)
            outLines.append(String(data: encoded, encoding: .utf8)!)
        }
        let finalOut = outLines.joined(separator: "\n") + "\n"
        try finalOut.write(toFile: outPath, atomically: true, encoding: .utf8)
    }
}
