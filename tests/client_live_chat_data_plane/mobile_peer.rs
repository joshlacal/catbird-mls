//! A loopback peer for device tests which run their own installed native library.
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// Set CATBIRD_MOBILE_PEER_READY to a private, per-run file. Its JSON carries
/// the loopback port and a one-use session capability for the device runner.
#[test]
#[ignore = "launch alongside the mobile foreground instrumentation test"]
fn round_trip() {
    let path = std::env::var_os("CATBIRD_MOBILE_PEER_READY").expect("private ready-file path");
    let peer = NseReceiptFixture::new();
    let hash = account_did_hash_hex(BOB_DID).unwrap();
    let db_key = peer.bob_keys.load_or_create_db_key(hash.clone()).unwrap();
    peer.bob.prepare_for_background().unwrap();
    let db = peer
        .root
        .join(format!("nse-receipt-bob/catbird-mls/{hash}.db"));
    let snapshot = json!({
        "database": STANDARD.encode(std::fs::read(db).unwrap()), "dbKey": STANDARD.encode(db_key),
        "accountHash": hash, "actorDid": BOB_DID, "deviceId": peer.bob_device,
        "conversationId": peer.cid, "dsDid": DS_DID, "dsUrl": DS_URL, "pdsUrl": PDS_URL
    });
    let transport = peer.ds.for_account(BOB_DID);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let nonce = new_id();
    let metadata = json!({"port": listener.local_addr().unwrap().port(), "nonce": nonce});
    std::fs::write(path, metadata.to_string()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(180);
    while Instant::now() < deadline {
        let mut socket = match listener.accept() {
            Ok((socket, _)) => socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(e) => panic!("mobile fixture accept: {e}"),
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let Some(command) = command(&socket) else {
            continue;
        };
        if command.get("nonce").and_then(Value::as_str) != Some(nonce.as_str()) {
            continue;
        }
        let done = command["op"] == "confirm";
        let reply = match command["op"].as_str() {
            Some("snapshot") => snapshot.clone(),
            Some("greet") => {
                peer.alice
                    .send_message(&peer.cid, &new_id(), "foreground hello from Alice")
                    .unwrap();
                json!({})
            }
            Some("exchange") => {
                let req: PlatformHttpRequest =
                    serde_json::from_value(command["request"].clone()).unwrap();
                serde_json::to_value(transport.execute_http(req).unwrap()).unwrap()
            }
            Some("confirm") => {
                peer.alice.sync().unwrap();
                let delivered = peer
                    .alice
                    .list_messages(&peer.cid, None, 50)
                    .unwrap()
                    .into_iter()
                    .any(|m| {
                        m.sender_did == BOB_DID
                            && m.plaintext_json.contains("foreground reply from Android")
                    });
                assert!(
                    delivered,
                    "independent peer did not decrypt the Android reply"
                );
                json!({"decrypted":true})
            }
            _ => continue,
        };
        let mut response = serde_json::to_vec(&reply).unwrap();
        response.push(b'\n');
        socket.write_all(&response).unwrap();
        if done {
            return;
        }
    }
    panic!("mobile foreground test did not complete within three minutes");
}

fn command(socket: &TcpStream) -> Option<Value> {
    socket.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut input = String::new();
    let limit = 2 * 1024 * 1024;
    BufReader::new(socket)
        .take(limit)
        .read_line(&mut input)
        .ok()?;
    if !input.ends_with('\n') {
        return None;
    }
    serde_json::from_str(&input).ok()
}
