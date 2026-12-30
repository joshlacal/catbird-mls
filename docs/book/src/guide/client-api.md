# Client API by area

`CatbirdMlsClient` is the native client entry point. Methods that return a Rust `Result` can throw in Swift and Kotlin. Use the API reference for exact signatures. [Rust API reference](../reference/api.md)

## Lifecycle and identity

| Method | Does |
|---|---|
| `open(config, keystore, transport, observer)` | Opens the account's database and returns the client |
| `account_did`, `account_did_hash` | The account, and the SHA-256 of its normalized DID used in file names and key-store IDs |
| `check_spaces_eligibility(scopes)` | Whether the granted OAuth scopes are enough for chat and backup |
| `enroll_device(scopes)` | Registers this device (idempotent) |
| `prepare_for_background`, `resume_from_background`, `is_handle_closed` | Suspension on iOS |
| `handle_darwin_push_wakeup` | Reload after the push extension committed |
| `sign_out_and_wipe` | Deletes local state and keys (erasing chats from the device; a plain sign-out keeps them) |
| `delete_account_data`, `delete_account_data_for_hosted_account` | Account deletion |

Free functions: `account_did_hash_hex`, `wipe_pre_cutover_local_artifacts`, `evaluate_spaces_eligibility`, `should_inline_push_ciphertext`, `process_push_notification`, and the voice helpers `ffi_prepare_voice_message` and `ffi_decode_opus_to_pcm`.

## Conversations

| Method | Does |
|---|---|
| `list_conversations(before_updated_ms, limit)` | Conversation list, newest first |
| `list_messages(conversation_id, before_seq, limit)` | Message history, page by page |
| `list_members`, `get_group_metadata` | Members and decrypted title, description and avatar |
| `create_group(...)` | Creates a group or a direct conversation |
| `pending_group_creations`, `pending_group_creation_status`, `retry_pending_group_creation`, `cancel_pending_group_creation` | Interrupted creations |
| `update_group_metadata(...)` | Changes the title, description or avatar |
| `add_group_members`, `remove_group_member` | Membership |
| `leave_conversation`, `close_conversation`, `fulfill_pending_group_leaves` | Leaving and closing |
| `reset_conversation` | An admin starting the conversation over in a new MLS group |
| `export_conversation_integrity_evidence_json` | The receipts and evidence the client holds for a conversation, for diagnosis |

## Group invite links and join requests

| Method | Does |
|---|---|
| `create_invite_link(input)` | Creates or rotates an encrypted group invite link (`open`, `approvalRequired`, or `allowedDids`) |
| `list_invite_links(conversation_id, include_revoked)` | Lists active (and optionally revoked) invite links for a group |
| `revoke_invite_link(conversation_id, invite_link_id)` | Revokes an active invite link and purges its encrypted preview on the DS |
| `preview_invite_link(raw_url_or_fragment)` | Fetches and locally decrypts the group preview from a `/join` link |
| `redeem_invite_link(raw_url_or_fragment)` | Redeems an invite link (admitting directly on open/allowlisted links or filing a join request) |
| `list_join_requests`, `list_own_join_requests` | Lists pending join requests for group admins or for the caller's own account |
| `resolve_join_request`, `withdraw_join_request` | Approves/rejects a pending join request as admin, or withdraws the caller's own request |

Free helper: `parse_invite_link_url(raw_url_or_fragment)`.

## Requests

`list_requests(consent_filter)`, `accept_direct_request(request_id)`, `decline_direct_request(request_id)`.

## Messages

| Method | Does |
|---|---|
| `send_message(conversation_id, message_id, text)` | Sends a message |
| `unsend_message(conversation_id, message_id)` | Broadcasts an authenticated live MLS unsend frame to peers, erases the local copy, and redacts the Labyrinth archive when history backup is enabled (succeeds for live peers even when backup is off) |
| `upload_conversation_attachment(conversation_id, bytes, mime_type)` | Encrypts and uploads an attachment; returns what to embed in the message |
| `acknowledge_entries_up_to(conversation_id, seq)` | Tells the delivery service which entries this device has |
| `get_read_state`, `advance_read_state`, `list_read_states` | Read positions, synced across the account's devices |

## Sync

`sync()` fetches and applies new entries and returns how many were applied.

## Devices and keys

| Method | Does |
|---|---|
| `list_devices` | The account's devices |
| `is_device_pending_approval`, `approve_device`, `approve_device_with_key` | New-device approval |
| `revoke_device(device_id)`, `retire_current_device` | Removing devices |
| `replenish_key_packages(count)` | Uploads more KeyPackages |
| `propose_peer_repin`, `repin_peer` | Accepting a contact's reset history keys after the hold |

## Push

`build_signed_push_gateway_registration(...)` builds the signed registration; `process_push_wake(wake)` handles a wake inside the app.

## History backup and recovery

`labyrinth_status`, `labyrinth_recovery_presence`, `history_backup_enabled`, `set_history_backup_enabled`, `list_pending_labyrinth_queue`, `flush_labyrinth_queue`, `setup_recovery_code`, `setup_recovery_code_with_receipt`, `restore_with_recovery_code`, `register_passkey_prf`, `restore_with_passkey_prf`, the one-time-code pairing methods, `list_recovery_methods`, `remove_recovery_method`, `acknowledge_recovery_attention`, `acknowledge_recovery_generation`, `revoke_labyrinth_device`, `import_conversation_history`, `rescue_conversation_on_kick`, `restore_conversation_from_owner_mailbox`, `verify_and_reindex_history`. See [History backup with Labyrinth](../overview/history-backup.md).

## Circles

These methods report `CircleFfiError` instead of `MLSError`.

The owner's list of approved accounts decides who receives a Circle key. It is kept encrypted in the owner's mailbox Space. A member list from a server is always passed as `server_member_dids`: it can leave accounts out of a key wrap but never bring one in.

| Method | Purpose |
|---|---|
| `circle_roster`, `cached_circle_roster`, `circle_ids_with_roster` | Read the list, compare it with the server's, and learn what needs attention. The cached list is for display only |
| `confirm_circle_roster` | Save the owner's answer to who is in the Circle. Also the first step for a new Circle |
| `approve_circle_member`, `remove_circle_member`, `settle_circle_member` | Record a decision before the server is told, and mark it done afterwards |
| `set_circle_history_policy` | Whether accounts added later see earlier posts |
| `circle_key_wrap`, `record_circle_key_version` | Wrap a key version, then record it once the published record was read back |
| `replace_circle_key` | Ask for a new key version |
| `check_circle_key_recipient` | Whether an account can receive a key, without wrapping one |
| `circle_key_generate`, `circle_key_open`, `circle_post_*` | Key and post encryption |
| `circle_story_seal`, `circle_story_open` | A picture for the members that ends within a day |

When `needs_new_key_version` is set, call `circle_key_wrap` without a `key_version`, publish the record, read it back and pass it to `record_circle_key_version`. If that call was interrupted, `uncommitted_key_version` says which record to read back.

Two errors ask for the owner. `NeedsConfirmation` means the list has to be confirmed first: there is none yet, this device was restored, a removed device could have written it, or it lacks changes this device has seen. `UnrecordedKeyVersion` means the server holds a key version the list does not mention; once its `ask_owner` is set, offer `replace_circle_key`.

To post a story, call `circle_story_seal` with a new address for the record. Nobody can be added afterwards, so show the owner who is in `excluded_dids` and in `missing` (approved, but the server no longer lists them); for those also in `unreachable_dids`, trying again may help. Then send `service_half` to the Circle service, and publish the record once the service has stored it. After any failure, seal again under another new address. To open one, pass the sealed part cut out of the record's raw bytes, not encoded again and without the record's other fields, along with the half from the service and the server's time.
