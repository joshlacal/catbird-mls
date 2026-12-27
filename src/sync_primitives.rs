//! Thin synchronization abstractions for deterministic Shuttle concurrency testing.
//!
//! Under default builds (`not(all(feature = "shuttle", not(target_arch = "wasm32")))`),
//! every type alias resolves directly to `std::sync` with zero runtime overhead.
//! Under `--features shuttle` on native targets, the same production structs run
//! on Shuttle's deterministic scheduler (`shuttle::sync`) with zero shadow models.

#[cfg(not(all(feature = "shuttle", not(target_arch = "wasm32"))))]
mod imp {
    pub use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    pub use std::sync::{
        Condvar, Mutex as StdMutex, MutexGuard as StdMutexGuard, RwLock as StdRwLock, TryLockError,
    };
    pub use std::thread::ThreadId;

    #[inline]
    pub fn current_thread_id() -> ThreadId {
        std::thread::current().id()
    }

    #[inline]
    pub fn yield_now() {}
}

#[cfg(all(feature = "shuttle", not(target_arch = "wasm32")))]
mod imp {
    pub use shuttle::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    pub use shuttle::sync::{
        Condvar, Mutex as StdMutex, MutexGuard as StdMutexGuard, RwLock as StdRwLock,
    };
    pub use shuttle::thread::ThreadId;
    pub use std::sync::TryLockError;

    #[inline]
    pub fn current_thread_id() -> ThreadId {
        shuttle::thread::current().id()
    }

    #[inline]
    pub fn yield_now() {
        shuttle::thread::yield_now();
    }
}

pub use imp::*;
