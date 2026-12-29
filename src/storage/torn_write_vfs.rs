//! Deterministic SQLite custom VFS (`catbird_torn_vfs`) beneath `bundled-sqlcipher` for
//! torn-write, sector-reordering, and un-fsynced power-loss torture (`Verification v2 §5.1`, `#260`).
//!
//! SQLCipher encrypts database pages and WAL frames in SQLite's pager layer *above* `sqlite3_vfs`,
//! so every `xWrite` and `xSync` intercepted here carries real encrypted pages and WAL frames.
//!
//! - `durable` advances **only** when SQLite invokes `xSync` (or a directory-synced `xDelete`).
//! - `pending_writes` records every un-synced `(offset, bytes)` write since the last `xSync`,
//!   enabling deterministic power-loss policies:
//!   - [`CrashPolicy::DropAllUnsynced`]: strict durable-only recovery (proves whether `xSync` ran).
//!   - [`CrashPolicy::ReorderAndDropSubset`]: persists later un-synced writes while dropping earlier
//!     un-synced writes (models SSD/flash write-cache reordering across non-barrier writes).
//!   - [`CrashPolicy::TornSubSectorInWalFrame`]: persists a partial `1..sector_bytes` sub-sector
//!     inside an un-synced WAL frame before `xSync` returns.
//!   - [`CrashPolicy::KeepMidWriteTear`]: materializes an exact mid-`xWrite` sector tear cut at
//!     WAL write ordinal `k`.

use std::cell::UnsafeCell;
use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, LazyLock, Mutex};

use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rusqlite::ffi;

pub const TORN_VFS_NAME: &str = "catbird_torn_vfs";
const TORN_VFS_NAME_CSTR: &CStr = c"catbird_torn_vfs";
const UNIX_VFS_CSTR: &CStr = c"unix";

/// Simulated physical storage sector size reported via `xSectorSize` and used for torn-sector math.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectorMode {
    Bytes512,
    Bytes4096,
}

impl SectorMode {
    pub const fn bytes(self) -> usize {
        match self {
            Self::Bytes512 => 512,
            Self::Bytes4096 => 4096,
        }
    }
}

/// Disk-image corruption / volatility policy applied when materializing a simulated power cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPolicy {
    /// Drop 100% of un-synced writes (main DB, `-wal`, `-journal` revert strictly to `durable`).
    DropAllUnsynced,
    /// Reorder un-synced writes (persist a non-empty tail/subset of later writes while dropping
    /// earlier un-synced writes) across main DB and `-wal`.
    ReorderAndDropSubset,
    /// Write a half-torn sub-sector (`1..sector_bytes`) inside an un-synced `-wal` frame while
    /// reverting main DB to `durable`.
    TornSubSectorInWalFrame,
    /// Materialize the exact disk image produced by a mid-`xWrite` ordinal power cut.
    KeepMidWriteTear,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum FileKind {
    MainDb = 1,
    Wal = 2,
    Journal = 3,
    Other = 4,
}

#[derive(Clone, Debug)]
struct PendingWrite {
    offset: usize,
    data: Vec<u8>,
}

#[derive(Clone, Default)]
struct SlotImage {
    durable: Vec<u8>,
    cache: Vec<u8>,
    pending_writes: Vec<PendingWrite>,
    unsynced_shrink: bool,
    xwrite_calls: u64,
    xsync_calls: u64,
    xsync_full_calls: u64,
    last_sync_flags: c_int,
}

impl SlotImage {
    fn from_disk(path: &Path) -> Self {
        let bytes = read_optional(path).ok().flatten().unwrap_or_default();
        Self {
            durable: bytes.clone(),
            cache: bytes,
            pending_writes: Vec::new(),
            unsynced_shrink: false,
            xwrite_calls: 0,
            xsync_calls: 0,
            xsync_full_calls: 0,
            last_sync_flags: 0,
        }
    }

    fn apply_write(&mut self, offset: usize, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let end = offset + data.len();
        if self.cache.len() < end {
            self.cache.resize(end, 0);
        }
        self.cache[offset..end].copy_from_slice(data);
        self.pending_writes.push(PendingWrite {
            offset,
            data: data.to_vec(),
        });
        self.xwrite_calls += 1;
    }

    fn apply_truncate(&mut self, size: usize) {
        self.cache.resize(size, 0);
        self.unsynced_shrink = true;
    }

    fn apply_sync(&mut self, flags: c_int) {
        self.durable.clone_from(&self.cache);
        self.pending_writes.clear();
        self.unsynced_shrink = false;
        self.xsync_calls += 1;
        if (flags & ffi::SQLITE_SYNC_FULL) != 0 {
            self.xsync_full_calls += 1;
        }
        self.last_sync_flags = flags;
    }

    fn apply_delete(&mut self, sync_dir: bool) {
        self.cache.clear();
        self.pending_writes.clear();
        if sync_dir {
            self.durable.clear();
            self.unsynced_shrink = false;
        } else {
            self.unsynced_shrink = true;
        }
    }
}

struct DbFamilyState {
    db_path: PathBuf,
    sector_mode: SectorMode,
    main_db: SlotImage,
    wal: SlotImage,
    journal: SlotImage,
    power_cut: bool,
    /// When set to `Some((remaining_writes_before_cut, seed))`, cuts power on the N-th WAL `xWrite`.
    arm_wal_write_cut: Option<(u64, u64)>,
    mid_write_tear: Option<(usize, usize)>,
    rejected_post_crash_ops: u64,
    open_files: usize,
}

impl DbFamilyState {
    fn new(db_path: PathBuf, sector_mode: SectorMode) -> Self {
        let wal_path = sidecar(&db_path, "-wal");
        let journal_path = sidecar(&db_path, "-journal");
        Self {
            main_db: SlotImage::from_disk(&db_path),
            wal: SlotImage::from_disk(&wal_path),
            journal: SlotImage::from_disk(&journal_path),
            db_path,
            sector_mode,
            power_cut: false,
            arm_wal_write_cut: None,
            mid_write_tear: None,
            rejected_post_crash_ops: 0,
            open_files: 0,
        }
    }

    fn slot_mut(&mut self, kind: FileKind) -> Option<&mut SlotImage> {
        match kind {
            FileKind::MainDb => Some(&mut self.main_db),
            FileKind::Wal => Some(&mut self.wal),
            FileKind::Journal => Some(&mut self.journal),
            FileKind::Other => None,
        }
    }
}

static VFS_REGISTRY: LazyLock<Mutex<BTreeMap<PathBuf, Arc<Mutex<DbFamilyState>>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

struct SyncVfsNode(UnsafeCell<ffi::sqlite3_vfs>);
// SAFETY: Once initialized inside `TORN_VFS_NODE`, the `sqlite3_vfs` fields written by Rust are
// immutable; only SQLite's global VFS registry mutates `pNext`, which SQLite serializes under its
// internal master mutex (`SQLITE_MUTEX_STATIC_VFSList`).
unsafe impl Sync for SyncVfsNode {}
// SAFETY: `SyncVfsNode` holds a static C descriptor with static function pointers and a process-
// lifetime `unix` `sqlite3_vfs` pointer; transferring ownership across threads introduces no race.
unsafe impl Send for SyncVfsNode {}

static TORN_VFS_NODE: LazyLock<SyncVfsNode> = LazyLock::new(|| {
    // SAFETY: `sqlite3_initialize` is idempotent and thread-safe; `UNIX_VFS_CSTR` is a static
    // NUL-terminated C string. Once non-null, `unix_vfs` points to SQLite's static built-in
    // `unix` VFS descriptor, whose `iVersion`, `szOsFile`, and `mxPathname` fields are immutable.
    unsafe {
        let init_rc = ffi::sqlite3_initialize();
        assert_eq!(
            init_rc,
            ffi::SQLITE_OK,
            "sqlite3_initialize failed: {init_rc}"
        );
        let unix_vfs = ffi::sqlite3_vfs_find(UNIX_VFS_CSTR.as_ptr());
        assert!(!unix_vfs.is_null(), "SQLite built-in unix VFS not found");
        assert!(
            (*unix_vfs).iVersion >= 2,
            "SQLite unix VFS must support iVersion >= 2 (got {})",
            (*unix_vfs).iVersion
        );
        assert!(
            (*unix_vfs).szOsFile > 0,
            "SQLite unix VFS reported invalid szOsFile {}",
            (*unix_vfs).szOsFile
        );
        let sz_os_file = c_int::try_from(std::mem::size_of::<TornFileHeader>())
            .ok()
            .and_then(|hdr| hdr.checked_add((*unix_vfs).szOsFile))
            .expect("TornFileHeader + unix szOsFile overflow");
        SyncVfsNode(UnsafeCell::new(ffi::sqlite3_vfs {
            iVersion: 2,
            szOsFile: sz_os_file,
            mxPathname: (*unix_vfs).mxPathname,
            pNext: ptr::null_mut(),
            zName: TORN_VFS_NAME_CSTR.as_ptr(),
            pAppData: unix_vfs.cast::<c_void>(),
            xOpen: Some(torn_x_open),
            xDelete: Some(torn_x_delete),
            xAccess: Some(torn_x_access),
            xFullPathname: Some(torn_x_full_pathname),
            xDlOpen: Some(torn_x_dl_open),
            xDlError: Some(torn_x_dl_error),
            xDlSym: Some(torn_x_dl_sym),
            xDlClose: Some(torn_x_dl_close),
            xRandomness: Some(torn_x_randomness),
            xSleep: Some(torn_x_sleep),
            xCurrentTime: Some(torn_x_current_time),
            xGetLastError: Some(torn_x_get_last_error),
            xCurrentTimeInt64: Some(torn_x_current_time_int64),
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        }))
    }
});

static VFS_INSTALL: LazyLock<()> = LazyLock::new(|| {
    // SAFETY: `TORN_VFS_NODE` resides in `'static` storage (`LazyLock`) as required by
    // `sqlite3_vfs_register`, and `LazyLock` guarantees single-execution registration.
    unsafe {
        let reg_rc = ffi::sqlite3_vfs_register(TORN_VFS_NODE.0.get(), 0);
        assert_eq!(
            reg_rc,
            ffi::SQLITE_OK,
            "sqlite3_vfs_register failed: {reg_rc}"
        );
    }
    crate::sim_hooks::set_sim_sqlite_vfs_name(TORN_VFS_NAME);
});

fn classify_path(raw: &Path) -> (PathBuf, FileKind) {
    let normalized = match (raw.parent(), raw.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            canon_parent.join(name)
        }
        _ => raw.to_path_buf(),
    };
    let s = normalized.to_string_lossy();
    if let Some(base) = s.strip_suffix("-wal") {
        (PathBuf::from(base), FileKind::Wal)
    } else if let Some(base) = s.strip_suffix("-journal") {
        (PathBuf::from(base), FileKind::Journal)
    } else if let Some(base) = s.strip_suffix("-shm") {
        (PathBuf::from(base), FileKind::Other)
    } else {
        (normalized, FileKind::MainDb)
    }
}

fn family_for_raw_path(
    raw: &Path,
    default_mode: SectorMode,
) -> (Arc<Mutex<DbFamilyState>>, FileKind) {
    let (base, kind) = classify_path(raw);
    let mut map = VFS_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let family = map
        .entry(base.clone())
        .or_insert_with(|| Arc::new(Mutex::new(DbFamilyState::new(base, default_mode))))
        .clone();
    (family, kind)
}

#[repr(C, align(8))]
struct TornFileHeader {
    base: ffi::sqlite3_file,
    family_ptr: *const Mutex<DbFamilyState>,
    kind: FileKind,
    inner_offset: usize,
}

const _: () = assert!(std::mem::size_of::<TornFileHeader>().is_multiple_of(8));

/// Returns a pointer to the embedded `unix` `sqlite3_file` allocated immediately after
/// `TornFileHeader` inside SQLite's `szOsFile` buffer.
///
/// # Safety
/// `p_file` must be a valid `sqlite3_file` buffer opened by `torn_x_open` with `inner_offset`
/// initialized and at least `size_of::<TornFileHeader>() + (*unix_vfs).szOsFile` bytes allocated.
unsafe fn inner_file(p_file: *mut ffi::sqlite3_file) -> *mut ffi::sqlite3_file {
    let hdr = p_file.cast::<TornFileHeader>();
    p_file
        .cast::<u8>()
        .add((*hdr).inner_offset)
        .cast::<ffi::sqlite3_file>()
}

/// Extracts the underlying `unix` `sqlite3_vfs` stored in `p_vfs->pAppData`.
///
/// # Safety
/// `p_vfs` must point to `TORN_VFS_NODE` (whose `pAppData` was initialized to `unix_vfs`).
unsafe fn base_vfs(p_vfs: *mut ffi::sqlite3_vfs) -> *mut ffi::sqlite3_vfs {
    (*p_vfs).pAppData.cast::<ffi::sqlite3_vfs>()
}

static IO_METHODS_V1: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 1,
    xClose: Some(torn_x_close),
    xRead: Some(torn_x_read),
    xWrite: Some(torn_x_write),
    xTruncate: Some(torn_x_truncate),
    xSync: Some(torn_x_sync),
    xFileSize: Some(torn_x_file_size),
    xLock: Some(torn_x_lock),
    xUnlock: Some(torn_x_unlock),
    xCheckReservedLock: Some(torn_x_check_reserved_lock),
    xFileControl: Some(torn_x_file_control),
    xSectorSize: Some(torn_x_sector_size),
    xDeviceCharacteristics: Some(torn_x_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: None,
    xUnfetch: None,
};

static IO_METHODS_V2: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2,
    xClose: Some(torn_x_close),
    xRead: Some(torn_x_read),
    xWrite: Some(torn_x_write),
    xTruncate: Some(torn_x_truncate),
    xSync: Some(torn_x_sync),
    xFileSize: Some(torn_x_file_size),
    xLock: Some(torn_x_lock),
    xUnlock: Some(torn_x_unlock),
    xCheckReservedLock: Some(torn_x_check_reserved_lock),
    xFileControl: Some(torn_x_file_control),
    xSectorSize: Some(torn_x_sector_size),
    xDeviceCharacteristics: Some(torn_x_device_characteristics),
    xShmMap: Some(torn_x_shm_map),
    xShmLock: Some(torn_x_shm_lock),
    xShmBarrier: Some(torn_x_shm_barrier),
    xShmUnmap: Some(torn_x_shm_unmap),
    // Disable mmap (`xFetch`) so 100% of reads and writes traverse `xRead` / `xWrite`.
    xFetch: None,
    xUnfetch: None,
};

unsafe extern "C" fn torn_x_open(
    p_vfs: *mut ffi::sqlite3_vfs,
    z_name: ffi::sqlite3_filename,
    p_file: *mut ffi::sqlite3_file,
    flags: c_int,
    p_out_flags: *mut c_int,
) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    let hdr = p_file.cast::<TornFileHeader>();
    let offset = std::mem::size_of::<TornFileHeader>();
    (*hdr).base.pMethods = ptr::null();
    (*hdr).family_ptr = ptr::null();
    (*hdr).kind = FileKind::Other;
    (*hdr).inner_offset = offset;

    let inner = p_file.cast::<u8>().add(offset).cast::<ffi::sqlite3_file>();
    ptr::write_bytes(inner.cast::<u8>(), 0, (*unix_vfs).szOsFile as usize);

    let rc = ((*unix_vfs).xOpen.expect("unix xOpen"))(unix_vfs, z_name, inner, flags, p_out_flags);
    if rc != ffi::SQLITE_OK || (*inner).pMethods.is_null() {
        return rc;
    }

    if !z_name.is_null() {
        let name = CStr::from_ptr(z_name).to_string_lossy();
        if !name.is_empty() {
            let (family, kind) =
                family_for_raw_path(Path::new(name.as_ref()), SectorMode::Bytes512);
            family.lock().unwrap_or_else(|e| e.into_inner()).open_files += 1;
            (*hdr).family_ptr = Arc::into_raw(family);
            (*hdr).kind = kind;
        }
    }

    let inner_methods = &*(*inner).pMethods;
    let has_shm = inner_methods.iVersion >= 2 && inner_methods.xShmMap.is_some();
    (*hdr).base.pMethods = if has_shm {
        &IO_METHODS_V2
    } else {
        &IO_METHODS_V1
    };
    ffi::SQLITE_OK
}

unsafe extern "C" fn torn_x_close(p_file: *mut ffi::sqlite3_file) -> c_int {
    let hdr = p_file.cast::<TornFileHeader>();
    let inner = inner_file(p_file);
    let rc = if !(*inner).pMethods.is_null() {
        ((*(*inner).pMethods).xClose.expect("unix xClose"))(inner)
    } else {
        ffi::SQLITE_OK
    };
    let ptr = (*hdr).family_ptr;
    if !ptr.is_null() {
        (*hdr).family_ptr = ptr::null();
        (*ptr).lock().unwrap_or_else(|e| e.into_inner()).open_files -= 1;
        drop(Arc::from_raw(ptr));
    }
    rc
}

unsafe extern "C" fn torn_x_read(
    p_file: *mut ffi::sqlite3_file,
    z_buf: *mut c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    let inner = inner_file(p_file);
    ((*(*inner).pMethods).xRead.expect("unix xRead"))(inner, z_buf, i_amt, i_ofst)
}

unsafe extern "C" fn torn_x_write(
    p_file: *mut ffi::sqlite3_file,
    z_buf: *const c_void,
    i_amt: c_int,
    i_ofst: ffi::sqlite3_int64,
) -> c_int {
    let hdr = &*p_file.cast::<TornFileHeader>();
    let inner = inner_file(p_file);
    let amt = i_amt.max(0) as usize;
    let offset = i_ofst.max(0) as usize;

    // Hold `fam` across the delegating `unix` syscall so concurrent Host+NSE handles cannot
    // observe writes landing after `power_cut` or sneaking into an in-flight `apply_sync()`.
    if !hdr.family_ptr.is_null() {
        let mut fam = (*hdr.family_ptr).lock().unwrap_or_else(|e| e.into_inner());
        if fam.power_cut {
            fam.rejected_post_crash_ops += 1;
            return ffi::SQLITE_IOERR;
        }
        if hdr.kind == FileKind::Wal && amt > 0 && !z_buf.is_null() {
            if let Some((remaining, seed)) = fam.arm_wal_write_cut {
                if remaining <= 1 {
                    fam.arm_wal_write_cut = None;
                    let sector_bytes = fam.sector_mode.bytes();
                    let mut rng = ChaCha20Rng::seed_from_u64(seed);
                    let prefix_len = if amt >= 2 {
                        let cap = amt.min(sector_bytes);
                        let sub = rng.random_range(1..cap);
                        let base_sec = if amt > sector_bytes {
                            rng.random_range(0..(amt / sector_bytes)) * sector_bytes
                        } else {
                            0
                        };
                        (base_sec + sub).min(amt - 1)
                    } else {
                        0
                    };
                    if prefix_len > 0 {
                        let slice = std::slice::from_raw_parts(z_buf.cast::<u8>(), prefix_len);
                        let _ = ((*(*inner).pMethods).xWrite.expect("unix xWrite"))(
                            inner,
                            z_buf,
                            prefix_len as c_int,
                            i_ofst,
                        );
                        fam.wal.apply_write(offset, slice);
                    }
                    let full_slice = std::slice::from_raw_parts(z_buf.cast::<u8>(), amt);
                    let wal = &mut fam.wal;
                    ensure_torn_region(
                        &mut wal.cache,
                        &wal.durable,
                        offset,
                        amt,
                        prefix_len,
                        full_slice,
                    );
                    fam.mid_write_tear = Some((offset, prefix_len));
                    fam.power_cut = true;
                    return ffi::SQLITE_IOERR;
                } else {
                    fam.arm_wal_write_cut = Some((remaining - 1, seed));
                }
            }
        }
        let rc = ((*(*inner).pMethods).xWrite.expect("unix xWrite"))(inner, z_buf, i_amt, i_ofst);
        if rc == ffi::SQLITE_OK && amt > 0 && !z_buf.is_null() {
            let slice = std::slice::from_raw_parts(z_buf.cast::<u8>(), amt);
            if let Some(slot) = fam.slot_mut(hdr.kind) {
                slot.apply_write(offset, slice);
            }
        }
        return rc;
    }

    ((*(*inner).pMethods).xWrite.expect("unix xWrite"))(inner, z_buf, i_amt, i_ofst)
}

unsafe extern "C" fn torn_x_truncate(
    p_file: *mut ffi::sqlite3_file,
    size: ffi::sqlite3_int64,
) -> c_int {
    let hdr = &*p_file.cast::<TornFileHeader>();
    let inner = inner_file(p_file);
    if !hdr.family_ptr.is_null() {
        let mut fam = (*hdr.family_ptr).lock().unwrap_or_else(|e| e.into_inner());
        if fam.power_cut {
            fam.rejected_post_crash_ops += 1;
            return ffi::SQLITE_IOERR;
        }
        let rc = ((*(*inner).pMethods).xTruncate.expect("unix xTruncate"))(inner, size);
        if rc == ffi::SQLITE_OK {
            if let Some(slot) = fam.slot_mut(hdr.kind) {
                slot.apply_truncate(size.max(0) as usize);
            }
        }
        return rc;
    }
    ((*(*inner).pMethods).xTruncate.expect("unix xTruncate"))(inner, size)
}

unsafe extern "C" fn torn_x_sync(p_file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    let hdr = &*p_file.cast::<TornFileHeader>();
    let inner = inner_file(p_file);
    if !hdr.family_ptr.is_null() {
        let mut fam = (*hdr.family_ptr).lock().unwrap_or_else(|e| e.into_inner());
        if fam.power_cut {
            fam.rejected_post_crash_ops += 1;
            return ffi::SQLITE_IOERR;
        }
        let rc = ((*(*inner).pMethods).xSync.expect("unix xSync"))(inner, flags);
        if rc == ffi::SQLITE_OK {
            if let Some(slot) = fam.slot_mut(hdr.kind) {
                slot.apply_sync(flags);
            }
            // Once `main_db` or `wal` reaches a durable `xSync` barrier after a prior rollback
            // journal deletion (e.g., initial switch to WAL mode), that journal deletion is durable.
            if matches!(hdr.kind, FileKind::MainDb | FileKind::Wal) && fam.journal.cache.is_empty()
            {
                fam.journal.durable.clear();
                fam.journal.unsynced_shrink = false;
            }
        }
        return rc;
    }
    ((*(*inner).pMethods).xSync.expect("unix xSync"))(inner, flags)
}

unsafe extern "C" fn torn_x_file_size(
    p_file: *mut ffi::sqlite3_file,
    p_size: *mut ffi::sqlite3_int64,
) -> c_int {
    let inner = inner_file(p_file);
    ((*(*inner).pMethods).xFileSize.expect("unix xFileSize"))(inner, p_size)
}

unsafe extern "C" fn torn_x_lock(p_file: *mut ffi::sqlite3_file, lock: c_int) -> c_int {
    let inner = inner_file(p_file);
    ((*(*inner).pMethods).xLock.expect("unix xLock"))(inner, lock)
}

unsafe extern "C" fn torn_x_unlock(p_file: *mut ffi::sqlite3_file, lock: c_int) -> c_int {
    let inner = inner_file(p_file);
    ((*(*inner).pMethods).xUnlock.expect("unix xUnlock"))(inner, lock)
}

unsafe extern "C" fn torn_x_check_reserved_lock(
    p_file: *mut ffi::sqlite3_file,
    p_res_out: *mut c_int,
) -> c_int {
    let inner = inner_file(p_file);
    ((*(*inner).pMethods)
        .xCheckReservedLock
        .expect("unix xCheckReservedLock"))(inner, p_res_out)
}

unsafe extern "C" fn torn_x_file_control(
    p_file: *mut ffi::sqlite3_file,
    op: c_int,
    p_arg: *mut c_void,
) -> c_int {
    if op == ffi::SQLITE_FCNTL_SIZE_HINT {
        return ffi::SQLITE_NOTFOUND;
    }
    let inner = inner_file(p_file);
    ((*(*inner).pMethods)
        .xFileControl
        .expect("unix xFileControl"))(inner, op, p_arg)
}

unsafe extern "C" fn torn_x_sector_size(p_file: *mut ffi::sqlite3_file) -> c_int {
    let hdr = &*p_file.cast::<TornFileHeader>();
    if !hdr.family_ptr.is_null() {
        let fam = (*hdr.family_ptr).lock().unwrap_or_else(|e| e.into_inner());
        return fam.sector_mode.bytes() as c_int;
    }
    SectorMode::Bytes512.bytes() as c_int
}

unsafe extern "C" fn torn_x_device_characteristics(_p_file: *mut ffi::sqlite3_file) -> c_int {
    // Report zero atomic/powersafe guarantees so sectors are explicitly tearable.
    0
}

unsafe extern "C" fn torn_x_shm_map(
    p_file: *mut ffi::sqlite3_file,
    i_pg: c_int,
    pgsz: c_int,
    is_write: c_int,
    pp: *mut *mut c_void,
) -> c_int {
    let inner = inner_file(p_file);
    ((*(*inner).pMethods).xShmMap.expect("unix xShmMap"))(inner, i_pg, pgsz, is_write, pp)
}

unsafe extern "C" fn torn_x_shm_lock(
    p_file: *mut ffi::sqlite3_file,
    offset: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    let inner = inner_file(p_file);
    ((*(*inner).pMethods).xShmLock.expect("unix xShmLock"))(inner, offset, n, flags)
}

unsafe extern "C" fn torn_x_shm_barrier(p_file: *mut ffi::sqlite3_file) {
    let inner = inner_file(p_file);
    if let Some(barrier) = (*(*inner).pMethods).xShmBarrier {
        barrier(inner);
    }
}

unsafe extern "C" fn torn_x_shm_unmap(p_file: *mut ffi::sqlite3_file, delete_flag: c_int) -> c_int {
    let hdr = &*p_file.cast::<TornFileHeader>();
    let effective_delete = if !hdr.family_ptr.is_null()
        && (*hdr.family_ptr)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .power_cut
    {
        0
    } else {
        delete_flag
    };
    let inner = inner_file(p_file);
    ((*(*inner).pMethods).xShmUnmap.expect("unix xShmUnmap"))(inner, effective_delete)
}

unsafe extern "C" fn torn_x_delete(
    p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    sync_dir: c_int,
) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    let tracked = if !z_name.is_null() {
        let name = CStr::from_ptr(z_name).to_string_lossy();
        (!name.is_empty())
            .then(|| family_for_raw_path(Path::new(name.as_ref()), SectorMode::Bytes512))
    } else {
        None
    };
    if let Some((family, kind)) = tracked {
        let mut fam = family.lock().unwrap_or_else(|e| e.into_inner());
        if fam.power_cut {
            fam.rejected_post_crash_ops += 1;
            return ffi::SQLITE_IOERR;
        }
        let rc = ((*unix_vfs).xDelete.expect("unix xDelete"))(unix_vfs, z_name, sync_dir);
        if rc == ffi::SQLITE_OK {
            // A clean post-checkpoint `-wal` unlink (when `main_db` is already synced) retires
            // the old WAL generation so a later WAL restart doesn't resurrect pre-checkpoint frames.
            let effective_sync =
                sync_dir != 0 || (kind == FileKind::Wal && fam.main_db.pending_writes.is_empty());
            if let Some(slot) = fam.slot_mut(kind) {
                slot.apply_delete(effective_sync);
            }
        }
        return rc;
    }
    ((*unix_vfs).xDelete.expect("unix xDelete"))(unix_vfs, z_name, sync_dir)
}

unsafe extern "C" fn torn_x_access(
    p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    flags: c_int,
    p_res_out: *mut c_int,
) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    ((*unix_vfs).xAccess.expect("unix xAccess"))(unix_vfs, z_name, flags, p_res_out)
}

unsafe extern "C" fn torn_x_full_pathname(
    p_vfs: *mut ffi::sqlite3_vfs,
    z_name: *const c_char,
    n_out: c_int,
    z_out: *mut c_char,
) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    ((*unix_vfs).xFullPathname.expect("unix xFullPathname"))(unix_vfs, z_name, n_out, z_out)
}

unsafe extern "C" fn torn_x_dl_open(
    p_vfs: *mut ffi::sqlite3_vfs,
    z_filename: *const c_char,
) -> *mut c_void {
    let unix_vfs = base_vfs(p_vfs);
    match (*unix_vfs).xDlOpen {
        Some(f) => f(unix_vfs, z_filename),
        None => ptr::null_mut(),
    }
}

unsafe extern "C" fn torn_x_dl_error(
    p_vfs: *mut ffi::sqlite3_vfs,
    n_byte: c_int,
    z_err_msg: *mut c_char,
) {
    let unix_vfs = base_vfs(p_vfs);
    if let Some(f) = (*unix_vfs).xDlError {
        f(unix_vfs, n_byte, z_err_msg);
    }
}

unsafe extern "C" fn torn_x_dl_sym(
    p_vfs: *mut ffi::sqlite3_vfs,
    p_handle: *mut c_void,
    z_symbol: *const c_char,
) -> Option<unsafe extern "C" fn(*mut ffi::sqlite3_vfs, *mut c_void, *const c_char)> {
    let unix_vfs = base_vfs(p_vfs);
    (*unix_vfs)
        .xDlSym
        .and_then(|f| f(unix_vfs, p_handle, z_symbol))
}

unsafe extern "C" fn torn_x_dl_close(p_vfs: *mut ffi::sqlite3_vfs, p_handle: *mut c_void) {
    let unix_vfs = base_vfs(p_vfs);
    if let Some(f) = (*unix_vfs).xDlClose {
        f(unix_vfs, p_handle);
    }
}

unsafe extern "C" fn torn_x_randomness(
    p_vfs: *mut ffi::sqlite3_vfs,
    n_byte: c_int,
    z_out: *mut c_char,
) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    ((*unix_vfs).xRandomness.expect("unix xRandomness"))(unix_vfs, n_byte, z_out)
}

unsafe extern "C" fn torn_x_sleep(p_vfs: *mut ffi::sqlite3_vfs, microseconds: c_int) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    ((*unix_vfs).xSleep.expect("unix xSleep"))(unix_vfs, microseconds)
}

unsafe extern "C" fn torn_x_current_time(p_vfs: *mut ffi::sqlite3_vfs, p_out: *mut f64) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    ((*unix_vfs).xCurrentTime.expect("unix xCurrentTime"))(unix_vfs, p_out)
}

unsafe extern "C" fn torn_x_get_last_error(
    p_vfs: *mut ffi::sqlite3_vfs,
    n_buf: c_int,
    z_buf: *mut c_char,
) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    match (*unix_vfs).xGetLastError {
        Some(f) => f(unix_vfs, n_buf, z_buf),
        None => 0,
    }
}

unsafe extern "C" fn torn_x_current_time_int64(
    p_vfs: *mut ffi::sqlite3_vfs,
    p_out: *mut ffi::sqlite3_int64,
) -> c_int {
    let unix_vfs = base_vfs(p_vfs);
    match (*unix_vfs).xCurrentTimeInt64 {
        Some(f) => f(unix_vfs, p_out),
        None => ffi::SQLITE_ERROR,
    }
}

fn ensure_torn_region(
    cache: &mut Vec<u8>,
    durable: &[u8],
    offset: usize,
    amt: usize,
    prefix_len: usize,
    untorn: &[u8],
) {
    let end = offset + amt;
    if cache.len() < end {
        cache.resize(end, 0);
    }
    let tail_start = offset + prefix_len;
    for (rel, byte) in cache[tail_start..end].iter_mut().enumerate() {
        *byte = durable.get(tail_start + rel).copied().unwrap_or(0);
    }
    if tail_start < end && cache[offset..end] == *untorn {
        cache[tail_start] ^= 0xff;
    }
}

/// Snapshot of physical VFS I/O counters for one SQLCipher database family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TornVfsStats {
    pub sector_mode: SectorMode,
    pub db_xwrite_calls: u64,
    pub db_xsync_calls: u64,
    pub wal_xwrite_calls: u64,
    pub wal_xsync_calls: u64,
    pub wal_xsync_full_calls: u64,
    pub wal_pending_writes: usize,
    pub durable_wal_bytes: usize,
    pub cache_wal_bytes: usize,
    pub open_files: usize,
    pub rejected_post_crash_ops: u64,
    pub power_cut: bool,
}

/// Outcome of materializing a simulated power cut to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrashOutcome {
    pub policy: CrashPolicy,
    pub sector_mode: SectorMode,
    pub wal_pending_writes_before_crash: usize,
    pub wal_writes_reordered_or_dropped: usize,
    pub mid_write_tear: Option<(usize, usize)>,
    pub persisted_wal_bytes: usize,
    pub rejected_post_crash_ops: u64,
}

/// Handle controlling torn-write and power-loss fault injection for one SQLCipher database family.
#[derive(Clone)]
pub struct TornWriteVfs {
    family: Arc<Mutex<DbFamilyState>>,
}

impl TornWriteVfs {
    /// Register `catbird_torn_vfs` with SQLite and route `MlsAccountDb::open_native` through it.
    pub fn install() {
        LazyLock::force(&VFS_INSTALL);
    }

    /// Attach or configure the VFS controller for `db_path` with the given physical sector size.
    pub fn for_db(db_path: &Path, sector_mode: SectorMode) -> Self {
        Self::install();
        let (family, _) = family_for_raw_path(db_path, sector_mode);
        family.lock().unwrap_or_else(|e| e.into_inner()).sector_mode = sector_mode;
        Self { family }
    }

    /// Diagnostic summary of `main_db` and `wal` durable/cache lengths and pending writes.
    pub fn debug_summary(&self) -> String {
        let fam = self.family.lock().unwrap_or_else(|e| e.into_inner());
        let wal_pending: Vec<(usize, usize)> = fam
            .wal
            .pending_writes
            .iter()
            .map(|w| (w.offset, w.data.len()))
            .collect();
        let db_pending: Vec<(usize, usize)> = fam
            .main_db
            .pending_writes
            .iter()
            .map(|w| (w.offset, w.data.len()))
            .collect();
        format!(
            "db(dur={},cache={},xw={},xs={},pend={:?}) wal(dur={},cache={},xw={},xs={},xfull={},pend={:?})",
            fam.main_db.durable.len(),
            fam.main_db.cache.len(),
            fam.main_db.xwrite_calls,
            fam.main_db.xsync_calls,
            db_pending,
            fam.wal.durable.len(),
            fam.wal.cache.len(),
            fam.wal.xwrite_calls,
            fam.wal.xsync_calls,
            fam.wal.xsync_full_calls,
            wal_pending,
        )
    }

    /// Current VFS telemetry and open-file count for this database family.
    pub fn stats(&self) -> TornVfsStats {
        let fam = self.family.lock().unwrap_or_else(|e| e.into_inner());
        TornVfsStats {
            sector_mode: fam.sector_mode,
            db_xwrite_calls: fam.main_db.xwrite_calls,
            db_xsync_calls: fam.main_db.xsync_calls,
            wal_xwrite_calls: fam.wal.xwrite_calls,
            wal_xsync_calls: fam.wal.xsync_calls,
            wal_xsync_full_calls: fam.wal.xsync_full_calls,
            wal_pending_writes: fam.wal.pending_writes.len(),
            durable_wal_bytes: fam.wal.durable.len(),
            cache_wal_bytes: fam.wal.cache.len(),
            open_files: fam.open_files,
            rejected_post_crash_ops: fam.rejected_post_crash_ops,
            power_cut: fam.power_cut,
        }
    }

    /// Arm a mid-`xWrite` power cut on the `ordinal`-th subsequent WAL `xWrite` (`ordinal >= 1`).
    pub fn arm_power_cut_at_wal_write(&self, ordinal: u64, seed: u64) {
        assert!(ordinal >= 1, "WAL write ordinal must be >= 1");
        let mut fam = self.family.lock().unwrap_or_else(|e| e.into_inner());
        fam.arm_wal_write_cut = Some((ordinal, seed));
        fam.mid_write_tear = None;
    }

    /// Disarm any pending mid-write cut without cutting power.
    pub fn disarm_wal_write_cut(&self) {
        let mut fam = self.family.lock().unwrap_or_else(|e| e.into_inner());
        fam.arm_wal_write_cut = None;
    }

    /// Fence the database family immediately (models sudden power loss before handle teardown).
    pub fn cut_power_now(&self) {
        let mut fam = self.family.lock().unwrap_or_else(|e| e.into_inner());
        fam.power_cut = true;
        fam.arm_wal_write_cut = None;
    }

    /// Materialize the post-crash disk image on fresh inodes (removing volatile `-shm`) and
    /// un-fence the family so fresh `MlsAccountDb::open_native` runs real SQLite/SQLCipher recovery.
    ///
    /// Panics if any SQLite handle on this database family is still open (`open_files > 0`).
    pub fn materialize_crash(&self, policy: CrashPolicy, seed: u64) -> io::Result<CrashOutcome> {
        let mut fam = self.family.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            fam.open_files, 0,
            "all SQLite handles must be dropped before materializing crash on {:?}",
            fam.db_path
        );
        let sector_mode = fam.sector_mode;
        let wal_pending_before = fam.wal.pending_writes.len();
        let rejected = fam.rejected_post_crash_ops;
        let mid_write_tear = fam.mid_write_tear;
        let mut rng = ChaCha20Rng::seed_from_u64(seed);

        let (post_db, post_wal, wal_affected) = match policy {
            CrashPolicy::DropAllUnsynced => (
                fam.main_db.durable.clone(),
                fam.wal.durable.clone(),
                wal_pending_before,
            ),
            CrashPolicy::KeepMidWriteTear => {
                // Keep durable main DB + the exact mid-write torn WAL cache produced before cut.
                (
                    fam.main_db.durable.clone(),
                    fam.wal.cache.clone(),
                    wal_pending_before.max(1),
                )
            }
            CrashPolicy::ReorderAndDropSubset => {
                let db_img = apply_reordered_subset(&fam.main_db, &mut rng).0;
                let (wal_img, dropped) = apply_reordered_subset(&fam.wal, &mut rng);
                (db_img, wal_img, dropped)
            }
            CrashPolicy::TornSubSectorInWalFrame => {
                let (wal_img, torn) = apply_torn_subsector_wal(&fam.wal, sector_mode, &mut rng);
                (fam.main_db.durable.clone(), wal_img, torn)
            }
        };

        let db_path = fam.db_path.clone();
        let wal_path = sidecar(&db_path, "-wal");
        let shm_path = sidecar(&db_path, "-shm");
        let journal_path = sidecar(&db_path, "-journal");

        // Volatile `-shm` is always discarded across power loss; write WAL before main DB
        // onto fresh inodes matching real crash recovery semantics.
        let _ = fs::remove_file(&shm_path);
        if post_wal.is_empty() {
            let _ = fs::remove_file(&wal_path);
        } else {
            write_fresh_file(&wal_path, &post_wal)?;
        }
        write_fresh_file(&db_path, &post_db)?;
        if fam.journal.durable.is_empty() {
            let _ = fs::remove_file(&journal_path);
        } else {
            write_fresh_file(&journal_path, &fam.journal.durable)?;
        }

        // Reboot state: post-crash disk image becomes the new durable baseline.
        let persisted_wal_bytes = post_wal.len();
        fam.main_db.durable = post_db.clone();
        fam.main_db.cache = post_db;
        fam.main_db.pending_writes.clear();
        fam.main_db.unsynced_shrink = false;

        fam.wal.durable = post_wal.clone();
        fam.wal.cache = post_wal;
        fam.wal.pending_writes.clear();
        fam.wal.unsynced_shrink = false;

        fam.journal.cache = fam.journal.durable.clone();
        fam.journal.pending_writes.clear();
        fam.journal.unsynced_shrink = false;

        fam.power_cut = false;
        fam.arm_wal_write_cut = None;
        fam.mid_write_tear = None;
        fam.rejected_post_crash_ops = 0;

        Ok(CrashOutcome {
            policy,
            sector_mode,
            wal_pending_writes_before_crash: wal_pending_before,
            wal_writes_reordered_or_dropped: wal_affected,
            mid_write_tear,
            persisted_wal_bytes,
            rejected_post_crash_ops: rejected,
        })
    }

    /// Forget VFS registry state under a temporary directory after verifying zero leaked FDs.
    pub fn evict_under(root: &Path) {
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let under = |path: &Path| path.starts_with(&canon) || path.starts_with(root);
        let mut map = VFS_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
        let leaked: Vec<String> = map
            .iter()
            .filter(|(path, _)| under(path.as_path()))
            .filter_map(|(path, family)| {
                let open = family.lock().unwrap_or_else(|e| e.into_inner()).open_files;
                (open > 0).then(|| format!("{} ({open} open files)", path.display()))
            })
            .collect();
        assert!(
            leaked.is_empty(),
            "TornWriteVfs::evict_under detected leaked SQLite FDs: {}",
            leaked.join(", ")
        );
        map.retain(|path, _| !under(path.as_path()));
    }
}

fn apply_reordered_subset(slot: &SlotImage, rng: &mut ChaCha20Rng) -> (Vec<u8>, usize) {
    let mut img = slot.durable.clone();
    let n = slot.pending_writes.len();
    if n == 0 {
        return (img, 0);
    }
    // Deterministically drop at least one earlier write and persist at least one later write
    // when `n >= 2` (true non-barrier write reordering); when `n == 1`, drop it.
    let mut dropped = 0usize;
    if n == 1 {
        return (img, 1);
    }
    let drop_idx = rng.random_range(0..(n - 1));
    let keep_later_idx = rng.random_range((drop_idx + 1)..n);
    for (idx, w) in slot.pending_writes.iter().enumerate() {
        let keep = if idx == drop_idx {
            false
        } else if idx == keep_later_idx {
            true
        } else {
            rng.random_bool(0.5)
        };
        if keep {
            let end = w.offset + w.data.len();
            if img.len() < end {
                img.resize(end, 0);
            }
            img[w.offset..end].copy_from_slice(&w.data);
        } else {
            dropped += 1;
        }
    }
    (img, dropped)
}

fn apply_torn_subsector_wal(
    slot: &SlotImage,
    sector_mode: SectorMode,
    rng: &mut ChaCha20Rng,
) -> (Vec<u8>, usize) {
    let mut img = slot.durable.clone();
    if slot.pending_writes.is_empty() {
        return (img, 0);
    }
    let sector_bytes = sector_mode.bytes();
    let last_idx = slot.pending_writes.len() - 1;
    // Apply earlier pending writes up to the target frame, then tear the final write mid-sector.
    for w in &slot.pending_writes[..last_idx] {
        let end = w.offset + w.data.len();
        if img.len() < end {
            img.resize(end, 0);
        }
        img[w.offset..end].copy_from_slice(&w.data);
    }
    let target = &slot.pending_writes[last_idx];
    let amt = target.data.len();
    if amt >= 2 {
        let cap = amt.min(sector_bytes);
        let prefix = rng.random_range(1..cap);
        let end = target.offset + amt;
        if img.len() < end {
            img.resize(end, 0);
        }
        img[target.offset..target.offset + prefix].copy_from_slice(&target.data[..prefix]);
        // Corrupt the tail byte so the torn sector never accidentally matches the valid ciphertext.
        let tail_pos = target.offset + prefix;
        if img[target.offset..end] == target.data[..] {
            img[tail_pos] ^= 0xff;
        }
    }
    (img, 1)
}

fn sidecar(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_fresh_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".{}.torn_tmp_{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sqlite"),
        std::process::id()
    ));
    let mut f = fs::File::create(&tmp_path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, path)?;
    Ok(())
}
