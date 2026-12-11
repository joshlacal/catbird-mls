// One established MLS conversation, two members, one outstanding Bob send.
// Every user send allocates a fresh message ID. LoseBobReply means that the
// service accepted the ciphertext before its response was lost. A retry uses
// the same ID, including after Bob reopens his local store.
module chat_delivery {
  pure val maxMessages = 12

  var lastAction: str
  var accepted: int      // Number of application messages in the service log.
  var issued: int        // Number of distinct messages composed by the users.
  var pending: int       // Logical ID of Bob's unresolved send, or zero.
  var aliceSynced: int   // Prefix confirmed by Alice's last explicit sync.
  var bobSynced: int     // Prefix confirmed by Bob's last explicit sync.

  action init = all {
    lastAction' = "Init", accepted' = 0, issued' = 0,
    pending' = 0, aliceSynced' = 0, bobSynced' = 0,
  }

  action submit(kind: str): bool = all {
    issued < maxMessages,
    kind != "LoseBobReply" or pending == 0,
    lastAction' = kind,
    issued' = issued + 1,
    accepted' = accepted + 1,
    pending' = if (kind == "LoseBobReply") issued + 1 else pending,
    aliceSynced' = aliceSynced, bobSynced' = bobSynced,
  }

  // A duplicate delivery of the request may get a new response. Only its
  // effect on the log matters. The test below also exercises a broken service
  // that appends an extra row without anyone composing a new message.
  action retryBob(extraRows: int): bool = all {
    pending > 0,
    lastAction' = "RetryBob", pending' = 0,
    accepted' = accepted + extraRows, issued' = issued,
    aliceSynced' = aliceSynced, bobSynced' = bobSynced,
  }

  action observe(kind: str): bool = all {
    lastAction' = kind, pending' = pending, accepted' = accepted, issued' = issued,
    aliceSynced' = if (kind == "SyncAlice") accepted else aliceSynced,
    bobSynced' = if (kind == "SyncBob") accepted else bobSynced,
  }

  action step = any {
    submit("SendAlice"), submit("SendBob"), submit("LoseBobReply"), retryBob(0),
    observe("SyncAlice"), observe("SyncBob"), observe("ReopenBob"),
  }

  val exactlyOnce = accepted == issued
  val allInvariants = all {
    exactlyOnce,
    0 <= issued and issued <= maxMessages,
    0 <= pending and pending <= issued,
    0 <= aliceSynced and aliceSynced <= accepted,
    0 <= bobSynced and bobSynced <= accepted,
  }

  // A fixed four-step path exported by the same `quint run` ITF path as the
  // randomized schedules. Stop at four steps to end at Alice's observation.
  action witnessStep = any {
    all { lastAction == "Init", submit("LoseBobReply") },
    all { lastAction == "LoseBobReply", observe("ReopenBob") },
    all { lastAction == "ReopenBob", retryBob(0) },
    all { lastAction == "RetryBob", observe("SyncAlice") },
  }

  run lostReplyRestartRetryPeerSyncTest =
    init.then(witnessStep).then(witnessStep).then(witnessStep).then(witnessStep)
        .expect(allInvariants and lastAction == "SyncAlice" and pending == 0
            and accepted == 1 and aliceSynced == 1)

  run reconciledRetryTest =
    init.then(submit("LoseBobReply")).then(observe("SyncBob"))
        .then(observe("ReopenBob")).then(retryBob(0)).then(observe("SyncAlice"))
        .expect(allInvariants and pending == 0 and accepted == 1
            and bobSynced == 1 and aliceSynced == 1)

  run laterBobSendWhilePendingTest =
    init.then(submit("LoseBobReply")).then(submit("SendBob"))
        .expect(allInvariants and pending == 1 and accepted == 2)
        .then(retryBob(0)).then(observe("SyncAlice"))
        .expect(allInvariants and pending == 0 and aliceSynced == 2)

  run interleavedSendAndReadTest =
    init.then(submit("LoseBobReply")).then(submit("SendAlice"))
        .then(observe("SyncAlice")).then(observe("ReopenBob"))
        .then(retryBob(0)).then(observe("SyncBob"))
        .expect(allInvariants and accepted == 2 and aliceSynced == 2 and bobSynced == 2)

  run detectsDuplicateAcceptanceTest =
    init.then(submit("LoseBobReply")).then(observe("ReopenBob"))
        .then(retryBob(1)).expect(accepted == 2 and issued == 1 and not(allInvariants))
}
