//! Heap cost of decoding a stored `openmls_kv` value.
//!
//! A ratchet tree row is mostly public keys, stored one byte per byte. Decoding must not rebuild
//! each of those bytes as a separate CBOR value first: that costs about 30 times the row, and the
//! iOS notification extension, which loads the tree to decrypt one message, has about 24 MiB in
//! total. This is its own test binary because it installs a counting allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use catbird_mls::storage::openmls_kv::{decode_kv_value, encode_kv_value};
use serde::{Deserialize, Serialize};

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

struct CountingAllocator;

fn record_growth(bytes: usize) {
    let live = LIVE_BYTES.fetch_add(bytes, Relaxed) + bytes;
    PEAK_BYTES.fetch_max(live, Relaxed);
}

// SAFETY: every call is forwarded unchanged to `System`; the counters never touch the memory.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            record_growth(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE_BYTES.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                record_growth(new_size - layout.size());
            } else {
                LIVE_BYTES.fetch_sub(layout.size() - new_size, Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Runs `work` and returns its result with the most heap it held above the starting level.
fn peak_heap_growth<T>(work: impl FnOnce() -> T) -> (T, usize) {
    let before = LIVE_BYTES.load(Relaxed);
    PEAK_BYTES.store(before, Relaxed);
    let out = work();
    (out, PEAK_BYTES.load(Relaxed).saturating_sub(before))
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct LeafIndex(u32);

/// The shape of one ratchet tree node under the chat ciphersuite: a 1,216-byte encryption key,
/// two 32-byte values and a short list of small indices.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct TreeNode {
    encryption_key: Vec<u8>,
    signature_key: Vec<u8>,
    parent_hash: Vec<u8>,
    unmerged_leaves: Vec<LeafIndex>,
}

fn tree(nodes: usize) -> Vec<Option<TreeNode>> {
    let bytes = |seed: usize, len: usize| (0..len).map(|i| (seed * 31 + i * 7) as u8).collect();
    (0..nodes)
        .map(|n| {
            Some(TreeNode {
                encryption_key: bytes(n, 1216),
                signature_key: bytes(n + 1, 32),
                parent_hash: bytes(n + 2, 32),
                unmerged_leaves: (0..4).map(|i| LeafIndex((n as u32 + i) % 200)).collect(),
            })
        })
        .collect()
}

#[test]
fn decoding_a_tree_row_holds_at_most_twice_the_row_in_heap() {
    let original = tree(1000);
    let row = encode_kv_value(&original).unwrap();

    let (decoded, growth) =
        peak_heap_growth(|| decode_kv_value::<Vec<Option<TreeNode>>>(&row).unwrap());

    assert_eq!(decoded, original);
    assert!(
        growth <= 2 * row.len(),
        "decoding a {} byte row held {} bytes of heap at its peak ({:.1} times the row)",
        row.len(),
        growth,
        growth as f64 / row.len() as f64
    );
}
