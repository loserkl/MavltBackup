//! Poison-resilient synchronization helpers for `std::sync::{Mutex, RwLock}`.
//!
//! Release binaries compile with `panic = "abort"`, so calling `.unwrap()` on a lock guard
//! turns any transient lock poisoning into an immediate daemon crash. These extension traits
//! recover the inner guard cleanly and emit a warning instead of panicking.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use tracing::warn;

/// Non-panicking lock acquisition for [`std::sync::Mutex`].
pub trait MutexExt<T> {
    /// Acquires the mutex, recovering the underlying guard if a previous holder panicked.
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for Mutex<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T> {
        match self.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                warn!("recovered from poisoned Mutex guard");
                poisoned.into_inner()
            }
        }
    }
}

/// Non-panicking lock acquisition for [`std::sync::RwLock`].
pub trait RwLockExt<T> {
    /// Acquires a shared read guard, recovering if a previous writer panicked.
    fn read_unpoisoned(&self) -> RwLockReadGuard<'_, T>;
    /// Acquires an exclusive write guard, recovering if a previous writer panicked.
    fn write_unpoisoned(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T> RwLockExt<T> for RwLock<T> {
    fn read_unpoisoned(&self) -> RwLockReadGuard<'_, T> {
        match self.read() {
            Ok(g) => g,
            Err(poisoned) => {
                warn!("recovered from poisoned RwLock read guard");
                poisoned.into_inner()
            }
        }
    }

    fn write_unpoisoned(&self) -> RwLockWriteGuard<'_, T> {
        match self.write() {
            Ok(g) => g,
            Err(poisoned) => {
                warn!("recovered from poisoned RwLock write guard");
                poisoned.into_inner()
            }
        }
    }
}
