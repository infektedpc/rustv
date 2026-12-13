//! Named mailbox registration (M6, R2).
//!
//! `RegisterName("sh")` / `LookupName("sh")` replaces
//! hardcoded PIDs and deterministic spawn order. The registry
//! itself lives in the kernel, on top of M5's global task
//! directory — the directory is the natural home for it, since
//! it already maps every live task's spawn-table name to its
//! pid.
//!
//! Two layers, consulted in order by `lookup_name`:
//!
//! 1. **The alias registry** (this module): a fixed array of
//!    32 `(name, pid)` pairs, written by `SYS_REGISTER_NAME`.
//!    A task registers an alias for its OWN pid — never
//!    another task's. An alias lets a service be known by a
//!    name different from its program name (the seat registers
//!    `"seat"`; a future service could register a well-known
//!    name). Aliases are removed when the task exits.
//! 2. **The global task directory** (`tasks::task_pid_by_name`):
//!    every live task's spawn-table name. Old programs that
//!    never register — `sh`, `hello`, `compositor`,
//!    `terminal` — still resolve by name, so the seat can
//!    grant them handles and `initctl` can find them without
//!    any of them changing.
//!
//! The alias table is a hand-rolled fixed array — the
//! `heapless::LinearMap<&str, u32, 32>` equivalent the spec
//! allows — so the kernel stays dependency-free (M1–M5
//! policy). The pure `NameRegistry` is host-testable; the
//! kernel static behind the spinlock is the live one.

use rustv_hal::heap::SpinLock;

/// Maximum registered aliases. Five services plus spares.
pub const MAX_NAMES: usize = 32;
/// Maximum alias length, in bytes. Program names are short;
/// 16 covers them with room.
pub const MAX_NAME_LEN: usize = 16;

/// One alias: a name and the pid that registered it.
#[derive(Debug, Clone, Copy)]
pub struct NameEntry {
    pub name: [u8; MAX_NAME_LEN],
    pub len: u8,
    pub pid: u32,
}

/// The alias registry: a fixed array, linear scan. Pure, so
/// the host tests can pin it without touching the kernel
/// static.
#[derive(Debug, Clone)]
pub struct NameRegistry {
    entries: [Option<NameEntry>; MAX_NAMES],
}

impl NameRegistry {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_NAMES],
        }
    }

    /// Register `name` for `pid`. The same pid re-registering
    /// the same name is a no-op success; a different pid
    /// holding the name is `-EEXIST`; an empty or over-long
    /// name, or a full table, is `-EINVAL` / `-ENOMEM`.
    /// Returns `Ok(())` or a negative errno.
    pub fn register(&mut self, name: &[u8], pid: u32) -> Result<(), i64> {
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(-crate::syscall::EINVAL);
        }
        for e in self.entries.iter().flatten() {
            if e.len as usize == name.len() && e.name[..name.len()] == name[..] {
                if e.pid == pid {
                    return Ok(());
                }
                return Err(-crate::syscall::EEXIST);
            }
        }
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                let mut buf = [0u8; MAX_NAME_LEN];
                buf[..name.len()].copy_from_slice(name);
                *slot = Some(NameEntry {
                    name: buf,
                    len: name.len() as u8,
                    pid,
                });
                return Ok(());
            }
        }
        Err(-crate::syscall::ENOMEM)
    }

    /// The pid registered under `name`, if any.
    pub fn lookup(&self, name: &[u8]) -> Option<u32> {
        self.entries.iter().flatten().find(|e| {
            e.len as usize == name.len() && e.name[..name.len()] == name[..]
        }).map(|e| e.pid)
    }

    /// Remove every alias held by `pid` (the exit path).
    pub fn unregister_pid(&mut self, pid: u32) {
        for slot in self.entries.iter_mut() {
            if slot.is_some_and(|e| e.pid == pid) {
                *slot = None;
            }
        }
    }

    /// Live alias count (a diagnostic for the boot log).
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// True when no alias is registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for NameRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// The live alias registry, behind the kernel spinlock. A leaf
/// lock: never held while another lock is taken (the directory
/// lookup in `lookup_name` runs after the guard is dropped).
static NAME_REGISTRY: SpinLock<NameRegistry> = SpinLock::new(NameRegistry::new());

/// Register `name` for `pid` (the `SYS_REGISTER_NAME` path).
/// Returns 0 or a negative errno.
pub fn register_name(name: &[u8], pid: u32) -> i64 {
    match NAME_REGISTRY.lock().register(name, pid) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Resolve `name` to a pid: the alias registry first, then
/// the global task directory (spawn-table names). Returns the
/// pid, or `None` when no live task has that name.
pub fn lookup_name(name: &[u8]) -> Option<u32> {
    if let Some(pid) = NAME_REGISTRY.lock().lookup(name) {
        return Some(pid);
    }
    // The guard is dropped before the directory scan (leaf
    // lock discipline — the two locks never nest).
    let Ok(s) = core::str::from_utf8(name) else {
        return None;
    };
    crate::tasks::task_pid_by_name(s)
}

/// Remove every alias held by `pid` (the exit path — called
/// from `move_to_dead` alongside `unregister_task`).
pub fn unregister_pid(pid: u32) {
    NAME_REGISTRY.lock().unregister_pid(pid);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_and_lookup_round_trips() {
        let mut r = NameRegistry::new();
        assert_eq!(r.register(b"sh", 4), Ok(()));
        assert_eq!(r.lookup(b"sh"), Some(4));
        assert_eq!(r.lookup(b"nope"), None);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn same_pid_re_registering_is_a_noop() {
        let mut r = NameRegistry::new();
        assert_eq!(r.register(b"seat", 6), Ok(()));
        assert_eq!(r.register(b"seat", 6), Ok(()));
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn another_pid_taking_a_name_is_eexist() {
        let mut r = NameRegistry::new();
        assert_eq!(r.register(b"sh", 4), Ok(()));
        assert_eq!(r.register(b"sh", 5), Err(-crate::syscall::EEXIST));
        assert_eq!(r.lookup(b"sh"), Some(4), "first holder keeps it");
    }

    #[test]
    fn empty_and_overlong_names_are_einval() {
        let mut r = NameRegistry::new();
        assert_eq!(r.register(b"", 4), Err(-crate::syscall::EINVAL));
        assert_eq!(
            r.register(b"0123456789abcdefg", 4),
            Err(-crate::syscall::EINVAL)
        );
    }

    #[test]
    fn unregister_pid_frees_the_name() {
        let mut r = NameRegistry::new();
        assert_eq!(r.register(b"seat", 6), Ok(()));
        assert_eq!(r.register(b"sh", 4), Ok(()));
        r.unregister_pid(6);
        assert_eq!(r.lookup(b"seat"), None);
        assert_eq!(r.lookup(b"sh"), Some(4));
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn registry_fills_at_32_entries() {
        let mut r = NameRegistry::new();
        for i in 0..MAX_NAMES {
            let name = alloc::format!("s{i}");
            assert_eq!(r.register(name.as_bytes(), 100 + i as u32), Ok(()));
        }
        assert_eq!(r.register(b"one-more", 999), Err(-crate::syscall::ENOMEM));
    }
}
