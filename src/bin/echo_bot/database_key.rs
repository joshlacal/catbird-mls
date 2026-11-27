//! Per-installation SQLCipher key for the standalone echo bot.

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use catbird_mls::storage::{derive_db_key_32_from_str, derive_sqlcipher_96hex_key_spec};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(super) fn database_key(path: &Path, did: &str, migrate_legacy: bool) -> Result<String> {
    let home = std::env::home_dir().ok_or("echo bot requires a private user profile")?;
    let vault = home.join(".catbird-echo-bot-keys");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&vault) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let metadata = fs::symlink_metadata(&vault)?;
    if !metadata.is_dir() {
        return Err("echo bot key store must be a private directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = fs::metadata(&home)?.uid();
        if metadata.mode() & 0o077 != 0 || metadata.uid() != uid {
            return Err("echo bot key store requires owner-only access".into());
        }
        File::open(&home)?.sync_all()?;
        let state_dir = path.parent().ok_or("missing state directory")?;
        let state_meta = fs::symlink_metadata(state_dir)?;
        if !state_meta.is_dir() || state_meta.uid() != uid || state_meta.mode() & 0o022 != 0 {
            return Err("echo bot state directory must belong to the user and prevent writes by other users".into());
        }
    }
    key_for_installation(&vault, path, did, migrate_legacy)
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn key_for_installation(
    vault: &Path,
    path: &Path,
    did: &str,
    migrate_legacy: bool,
) -> Result<String> {
    let parent = path
        .parent()
        .ok_or("missing echo bot database directory")?
        .canonicalize()?;
    let install = hex::encode(Sha256::digest(parent.as_os_str().as_encoded_bytes()));
    let key_path = vault.join(format!("{install}.key"));
    let lock = private_options()
        .create(true)
        .truncate(false)
        .open(vault.join(format!("{install}.lock")))?;
    lock.lock()?;
    let mut key = Zeroizing::new([0u8; 32]);
    match File::open(&key_path) {
        Ok(mut existing) => {
            if existing.metadata()?.len() != 32 {
                return Err("invalid stored echo bot database key length".into());
            }
            existing.read_exact(&mut *key)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if path.try_exists()? && !migrate_legacy {
                return Err("echo bot database exists without its private key; restore the key or use --migrate-legacy-db-key for a trusted legacy database".into());
            }
            OsRng.try_fill_bytes(&mut *key)?;
            let temporary = key_path.with_extension("pending");
            // The lock serializes recovery of an unpublished key after interruption.
            let mut file = private_options()
                .create(true)
                .truncate(true)
                .open(&temporary)?;
            file.write_all(key.as_slice())?;
            file.sync_all()?;
            drop(file);
            fs::rename(temporary, &key_path)?;
            #[cfg(unix)]
            File::open(vault)?.sync_all()?;
        }
        Err(e) => return Err(e.into()),
    }
    if migrate_legacy && path.try_exists()? {
        rekey_legacy_database(path, did, &key)?;
    }
    Ok(hex::encode(key.as_slice()))
}

fn open_keyed(path: &Path, key: &[u8; 32]) -> Result<Connection> {
    // Common system temp paths contain OS-managed links such as /var on macOS.
    // Resolve the directory while keeping NOFOLLOW on the database file itself.
    let path = path
        .parent()
        .ok_or("missing database directory")?
        .canonicalize()?
        .join(path.file_name().ok_or("missing database name")?);
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(key));
    conn.execute_batch(&Zeroizing::new(format!(
        "PRAGMA key = \"{}\"; PRAGMA cipher_plaintext_header_size = 32;",
        spec.as_str()
    )))?;
    conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
        r.get::<_, i64>(0)
    })?;
    Ok(conn)
}

fn rekey_legacy_database(path: &Path, did: &str, key: &[u8; 32]) -> Result<()> {
    if open_keyed(path, key).is_ok() {
        return Ok(());
    }
    let old_key = Zeroizing::new(derive_db_key_32_from_str(&format!("echo-bot-key-{did}")));
    let conn = open_keyed(path, &old_key)?;
    let mode: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err("close all other echo bot readers before migrating the database key".into());
    }
    let spec = Zeroizing::new(derive_sqlcipher_96hex_key_spec(key));
    conn.execute_batch(&Zeroizing::new(format!(
        "PRAGMA rekey = \"{}\";",
        spec.as_str()
    )))?;
    drop(conn);
    open_keyed(path, key)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_private_persistent_and_distinct_per_installation() {
        let keys = tempfile::tempdir().unwrap();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let key = |dir: &Path| {
            key_for_installation(keys.path(), &dir.join("echo-bot.db"), "bot", false).unwrap()
        };
        assert_eq!(key(a.path()), key(a.path()));
        assert_ne!(key(a.path()), key(b.path()));
        #[cfg(unix)]
        for entry in fs::read_dir(keys.path()).unwrap() {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                entry.unwrap().metadata().unwrap().permissions().mode() & 0o077,
                0
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn published_key_can_resume_rotation_through_a_linked_parent() {
        let keys = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let links = tempfile::tempdir().unwrap();
        let alias = links.path().join("state");
        std::os::unix::fs::symlink(state.path(), &alias).unwrap();
        let path = alias.join("echo-bot.db");
        // A key was persisted, but the process stopped before opening the old database.
        let key = key_for_installation(keys.path(), &path, "bot", false).unwrap();
        File::create(&path).unwrap();
        let old = derive_db_key_32_from_str("echo-bot-key-bot");
        let conn = open_keyed(&path, &old).unwrap();
        conn.execute_batch("CREATE TABLE marker(value INTEGER); INSERT INTO marker VALUES(8)")
            .unwrap();
        drop(conn);
        assert_eq!(
            key_for_installation(keys.path(), &path, "bot", true).unwrap(),
            key
        );
        let conn = open_keyed(
            &state.path().join("echo-bot.db"),
            &derive_db_key_32_from_str(&key),
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT value FROM marker", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            8
        );
    }

    #[test]
    fn legacy_key_rotation_is_explicit_and_preserves_data_on_retry() {
        let keys = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("echo-bot.db");
        File::create(&path).unwrap();
        let old = derive_db_key_32_from_str("echo-bot-key-bot");
        let conn = open_keyed(&path, &old).unwrap();
        conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE marker(value INTEGER); INSERT INTO marker VALUES(7);").unwrap();
        drop(conn);
        assert!(key_for_installation(keys.path(), &path, "bot", false).is_err());
        let key = key_for_installation(keys.path(), &path, "bot", true).unwrap();
        assert_eq!(
            key,
            key_for_installation(keys.path(), &path, "bot", true).unwrap()
        );
        assert_eq!(
            key,
            key_for_installation(keys.path(), &path, "bot", false).unwrap()
        );
        assert!(open_keyed(&path, &old).is_err());
        let conn = open_keyed(&path, &derive_db_key_32_from_str(&key)).unwrap();
        assert_eq!(
            conn.query_row("SELECT value FROM marker", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            7
        );
    }
}
