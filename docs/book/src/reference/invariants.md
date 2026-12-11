# Invariants

These are the numbered safety rules referenced by the client and its tests. The full definitions and verification methods live in `docs/INVARIANTS.md` in the Catbird+Petrel workspace.

| Invariant | As used in the code |
|---|---|
| `I1` | The conversation ID stays fixed when recovery rotates its MLS group ID |
| `I2` | Entries are applied in sequence order through a single cursor per conversation |
| `I3` | The delivery service accepts a change before any client merges it locally |
| `I4` | Every MLS leaf's signature key must match a device the account published on its PDS |
| `I5` | The members an archived message is addressed to are the authenticated roster |
| `I6` | No network call inside a database write transaction |
| `I7` | After another process (the push extension) writes, the app reconciles through SQLite's `data_version` |
| `I8` | The database is SQLCipher with a 32-byte raw key and an HKDF-derived salt |
| `I9` | `prepare_for_background` checkpoints and releases the database before suspension |
| `I10` | The push extension never refreshes OAuth tokens |
| `I11` | The push extension closes the database and posts a Darwin notification after it commits |
| `I12` | A push wake inlines ciphertext of at most 2,200 bytes |
| `I13` | Each entry carries a sequencer receipt that binds a blinded archive commitment |
| `I14` | The delivery service is a directory and sequencer, not a content store |
| `I15` | Enrollment requires a compatible Spaces host and the required OAuth scopes |
| `I16` | The MLS ciphersuite uses ML-KEM-768 and X25519 (`0x0010`). Labyrinth also uses hybrid key establishment. |
