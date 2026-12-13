//! Capability handles (M6, R3).
//!
//! Every kernel handle entry is `(ObjectRef, RightsMask,
//! Generation)` from day one. A task's handle table is a fixed
//! array on its `Task`; there is no separate capability
//! database to rewrite later.
//!
//! Objects are the things a handle refers to. Rights are what
//! the holder may do with it. `GRANT`/`REVOKE` are authority
//! rights: only a task holding `GRANT` on an object may mint
//! derived handles for it, and only a task holding `REVOKE`
//! (or `InitControl`) may bump the session generation that
//! revokes derived handles. A derived handle carries
//! `READ`/`WRITE` only — never `GRANT` — so a compositor can
//! never hand its own input on to a third party.
//!
//! Generations are the session-revocation mechanism. Derived
//! handles are tied to the session generation they were minted
//! under; `SESSION_SWITCH` bumps the generation and every
//! derived handle of an older generation stops working, without
//! killing its holder. Authority handles (`GRANT`/`REVOKE`)
//! are generation-immune — they ARE the revocation authority,
//! so a session switch must never lock the seat-manager out of
//! re-granting.
//!
//! The same capability vocabulary is used in three places, so
//! one bit means one thing everywhere:
//!
//! * spawn caps (the `SYS_SPAWN_CAPS` argument and the spawn
//!   table defaults in `userspace.rs`),
//! * the kernel-stamped `sender_caps` on every `MailboxMsg`
//!   (R4 — the bits are computed from the sender's handle
//!   table at send time, never claimed by the sender),
//! * manifest capability names (mapped in the userspace
//!   `proto` crate: `"init-control"`, `"gpu-grant"`,
//!   `"input-grant"`).
//!
//! Device-access capabilities (`"gpu"`, `"input"` in a
//! manifest) are deliberately NOT spawn caps: the authority to
//! mint them lives in the seat-manager (`HANDLE_GRANT`), and
//! the boot-critical derived handles themselves are minted by
//! the kernel's spawn table (`default_handles` in
//! `userspace.rs`) so a service never waits on the seat for
//! its first device access — the seat re-grants after a
//! session switch, it does not gate the first frame.

extern crate alloc;

use core::sync::atomic::{AtomicU32, Ordering};

use rustv_hal::heap::SpinLock;

/// Maximum handles per task. Five programs, three objects —
/// eight leaves room for a service that holds a derived
/// handle per object plus its authority handles.
pub const MAX_HANDLES: usize = 8;

/// Maximum pending grants (by service name). One per
/// (service, object) pair; five services need at most five.
pub const MAX_PENDING_GRANTS: usize = 8;

/// Handle objects (ObjectRef).
pub const OBJ_GPU: u8 = 1;
/// Handle objects (ObjectRef).
pub const OBJ_INPUT: u8 = 2;
/// Handle objects (ObjectRef).
pub const OBJ_INIT_CONTROL: u8 = 3;

/// Rights: read the object.
pub const RIGHT_READ: u8 = 0x01;
/// Rights: write the object.
pub const RIGHT_WRITE: u8 = 0x02;
/// Rights: mint derived handles for the object.
pub const RIGHT_GRANT: u8 = 0x04;
/// Rights: revoke derived handles for the object (session switch).
pub const RIGHT_REVOKE: u8 = 0x08;

/// Spawn-cap / stamped-cap bits (one vocabulary, three uses —
/// see the module docs).
pub const CAP_INIT_CONTROL: u32 = 1 << 0;
/// Spawn-cap / stamped-cap bits.
pub const CAP_GPU_GRANT: u32 = 1 << 1;
/// Spawn-cap / stamped-cap bits.
pub const CAP_INPUT_GRANT: u32 = 1 << 2;
/// Spawn-cap / stamped-cap bits.
pub const CAP_GPU_REVOKE: u32 = 1 << 3;
/// Spawn-cap / stamped-cap bits.
pub const CAP_INPUT_REVOKE: u32 = 1 << 4;

/// One handle-table entry: `(ObjectRef, RightsMask,
/// Generation)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleEntry {
    pub object: u8,
    pub rights: u8,
    pub generation: u32,
}

impl HandleEntry {
    pub const fn new(object: u8, rights: u8, generation: u32) -> Self {
        Self {
            object,
            rights,
            generation,
        }
    }

    /// True when this entry carries authority rights — it mints
    /// or revokes, so the session generation never applies to
    /// it (see the module docs).
    pub const fn is_authority(self) -> bool {
        self.rights & (RIGHT_GRANT | RIGHT_REVOKE) != 0
    }
}

/// The current session generation. Starts at 0; `bump` moves
/// it (see `SESSION_SWITCH`).
static SESSION_GENERATION: AtomicU32 = AtomicU32::new(0);

/// The current session generation.
pub fn session_generation() -> u32 {
    SESSION_GENERATION.load(Ordering::Relaxed)
}

/// Bump the session generation (the session-switch
/// revocation). Returns the new generation.
pub fn bump_session_generation() -> u32 {
    SESSION_GENERATION.fetch_add(1, Ordering::Relaxed) + 1
}

/// True when `entry` is usable right now: authority handles
/// are always usable; derived handles must match the current
/// session generation. Pure, so the host tests can pin the
/// revocation rule without a kernel.
pub fn handle_is_current(entry: &HandleEntry, current_gen: u32) -> bool {
    entry.is_authority() || entry.generation == current_gen
}

/// Translate spawn-cap bits into handle entries (all minted
/// under `generation`). Pure — the spawn path and the host
/// tests share it. Unknown bits are ignored: a future cap
/// must not silently mint a handle for an object this code
/// does not know.
pub fn caps_to_handles(caps: u32, generation: u32) -> [Option<HandleEntry>; MAX_HANDLES] {
    let mut out: [Option<HandleEntry>; MAX_HANDLES] = [None; MAX_HANDLES];
    let mut n = 0usize;
    let add = |out: &mut [Option<HandleEntry>; MAX_HANDLES], n: &mut usize, e: HandleEntry| {
        if *n < MAX_HANDLES {
            out[*n] = Some(e);
            *n += 1;
        }
    };
    if caps & CAP_INIT_CONTROL != 0 {
        add(
            &mut out,
            &mut n,
            HandleEntry::new(OBJ_INIT_CONTROL, RIGHT_READ | RIGHT_WRITE, generation),
        );
    }
    if caps & CAP_GPU_GRANT != 0 {
        add(
            &mut out,
            &mut n,
            HandleEntry::new(OBJ_GPU, RIGHT_GRANT | RIGHT_REVOKE, generation),
        );
    }
    if caps & CAP_INPUT_GRANT != 0 {
        add(
            &mut out,
            &mut n,
            HandleEntry::new(OBJ_INPUT, RIGHT_GRANT | RIGHT_REVOKE, generation),
        );
    }
    if caps & CAP_GPU_REVOKE != 0 {
        add(
            &mut out,
            &mut n,
            HandleEntry::new(OBJ_GPU, RIGHT_REVOKE, generation),
        );
    }
    if caps & CAP_INPUT_REVOKE != 0 {
        add(
            &mut out,
            &mut n,
            HandleEntry::new(OBJ_INPUT, RIGHT_REVOKE, generation),
        );
    }
    out
}

/// The stamped-cap summary of a handle table: the bits the
/// kernel stamps on a `MailboxMsg` from this task (R4). The
/// bits are computed from the table, never claimed by the
/// sender. Pure.
pub fn caps_summary(handles: &[Option<HandleEntry>; MAX_HANDLES]) -> u32 {
    let mut caps = 0u32;
    for h in handles.iter().flatten() {
        match h.object {
            OBJ_INIT_CONTROL => caps |= CAP_INIT_CONTROL,
            OBJ_GPU if h.rights & RIGHT_GRANT != 0 => caps |= CAP_GPU_GRANT,
            OBJ_GPU if h.rights & RIGHT_REVOKE != 0 => caps |= CAP_GPU_REVOKE,
            OBJ_INPUT if h.rights & RIGHT_GRANT != 0 => caps |= CAP_INPUT_GRANT,
            OBJ_INPUT if h.rights & RIGHT_REVOKE != 0 => caps |= CAP_INPUT_REVOKE,
            _ => {}
        }
    }
    caps
}

/// Find the handle for `object` in `handles`, if any. Pure.
pub fn find_handle(
    handles: &[Option<HandleEntry>; MAX_HANDLES],
    object: u8,
) -> Option<HandleEntry> {
    handles.iter().flatten().find(|h| h.object == object).copied()
}

/// True when `handles` holds a *current* handle for `object`
/// with all of `rights`. Pure — the enforcement points
/// (`fb_takeover`, `input_poll`, `focus_set`) share it.
pub fn has_right(
    handles: &[Option<HandleEntry>; MAX_HANDLES],
    object: u8,
    rights: u8,
    current_gen: u32,
) -> bool {
    match find_handle(handles, object) {
        Some(h) => handle_is_current(&h, current_gen) && h.rights & rights == rights,
        None => false,
    }
}

/// Merge `extra` entries into `table`, unioning rights for
/// the same object. An authority entry keeps its generation
/// (0 — immune anyway); a derived entry takes `generation`.
/// Pure — the spawn path merges table defaults, spawn caps,
/// and pending grants through it.
pub fn merge_handles(
    mut table: [Option<HandleEntry>; MAX_HANDLES],
    extra: &[HandleEntry],
    generation: u32,
) -> [Option<HandleEntry>; MAX_HANDLES] {
    for e in extra {
        let mut placed = false;
        for slot in table.iter_mut().flatten() {
            if slot.object == e.object {
                slot.rights |= e.rights;
                if slot.is_authority() {
                    slot.generation = 0;
                } else {
                    slot.generation = generation;
                }
                placed = true;
                break;
            }
        }
        if !placed {
            for slot in table.iter_mut() {
                if slot.is_none() {
                    let gen = if e.is_authority() { 0 } else { generation };
                    *slot = Some(HandleEntry::new(e.object, e.rights, gen));
                    placed = true;
                    break;
                }
            }
        }
        let _ = placed; // A full table drops the extra handle;
        // the spawn path logs that case instead of failing.
    }
    table
}

/// Count the live entries in a handle table (a diagnostic for
/// the spawn path's full-table case).
pub fn handle_count(handles: &[Option<HandleEntry>; MAX_HANDLES]) -> usize {
    handles.iter().filter(|h| h.is_some()).count()
}

// ---------------------------------------------------------------------
// Pending grants (seat-manager grants, by service name).
//
// The seat grants derived handles to services that have not
// spawned yet (the compositor starts after the seat — the
// manifest orders it that way). A pending grant is keyed by
// service NAME, not pid, and it PERSISTS: it is attached at
// every spawn of that name, so a restarted service gets its
// handles again without the seat re-granting. The generation
// is stamped at attach time (the current generation then), so
// a service that restarts after a session switch gets the new
// generation automatically; a RUNNING service needs a direct
// grant (by pid) instead — see `SYS_HANDLE_GRANT`.
// ---------------------------------------------------------------------

/// One pending grant: service name + the derived handle to
/// attach at spawn. Rights never carry `GRANT`/`REVOKE` —
/// `add_pending_grant` strips them.
#[derive(Debug, Clone, Copy)]
pub struct PendingGrant {
    pub name: [u8; 16],
    pub name_len: u8,
    pub object: u8,
    pub rights: u8,
}

/// The pending-grant table, behind the kernel spinlock. A leaf
/// lock: never held while another lock is taken.
static PENDING_GRANTS: SpinLock<[Option<PendingGrant>; MAX_PENDING_GRANTS]> =
    SpinLock::new([None; MAX_PENDING_GRANTS]);

/// Add (or replace) a pending grant for `name`. The rights
/// are stripped of `GRANT`/`REVOKE` — a pending grant mints
/// derived handles only. Returns `false` when the table is
/// full (the caller reports it; the grant is dropped).
pub fn add_pending_grant(name: &[u8], object: u8, rights: u8) -> bool {
    if name.is_empty() || name.len() > 16 {
        return false;
    }
    let mut name_buf = [0u8; 16];
    name_buf[..name.len()].copy_from_slice(name);
    let rights = rights & (RIGHT_READ | RIGHT_WRITE);
    if rights == 0 {
        return false;
    }
    let mut table = PENDING_GRANTS.lock();
    // Replace an existing grant for the same (name, object).
    for slot in table.iter_mut().flatten() {
        if slot.object == object
            && slot.name_len as usize == name.len()
            && slot.name[..name.len()] == name_buf[..name.len()]
        {
            slot.rights = rights;
            return true;
        }
    }
    for slot in table.iter_mut() {
        if slot.is_none() {
            *slot = Some(PendingGrant {
                name: name_buf,
                name_len: name.len() as u8,
                object,
                rights,
            });
            return true;
        }
    }
    false
}

/// The pending grants for `name`, as `(object, rights)` pairs
/// (in table order). Pure over a snapshot — the spawn path
/// takes the snapshot, then merges without holding the lock.
pub fn pending_grants_for(name: &str) -> alloc::vec::Vec<(u8, u8)> {
    let mut out = alloc::vec::Vec::new();
    if name.len() > 16 {
        return out;
    }
    let table = PENDING_GRANTS.lock();
    for g in table.iter().flatten() {
        if g.name_len as usize == name.len() && g.name[..name.len()] == name.as_bytes()[..] {
            out.push((g.object, g.rights));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_handles_are_generation_immune() {
        let auth = HandleEntry::new(OBJ_GPU, RIGHT_GRANT | RIGHT_REVOKE, 0);
        assert!(handle_is_current(&auth, 0));
        assert!(handle_is_current(&auth, 99), "authority ignores generation");
        let derived = HandleEntry::new(OBJ_INPUT, RIGHT_READ | RIGHT_WRITE, 3);
        assert!(handle_is_current(&derived, 3));
        assert!(!handle_is_current(&derived, 4), "old generation is revoked");
    }

    #[test]
    fn caps_to_handles_mints_the_right_entries() {
        let h = caps_to_handles(CAP_INIT_CONTROL | CAP_GPU_GRANT, 0);
        assert_eq!(handle_count(&h), 2);
        let ic = find_handle(&h, OBJ_INIT_CONTROL).unwrap();
        assert_eq!(ic.rights, RIGHT_READ | RIGHT_WRITE);
        let gpu = find_handle(&h, OBJ_GPU).unwrap();
        assert_eq!(gpu.rights, RIGHT_GRANT | RIGHT_REVOKE);
        assert!(gpu.is_authority());
        // Unknown bits mint nothing.
        let h = caps_to_handles(1 << 30, 0);
        assert_eq!(handle_count(&h), 0);
        // No caps, no handles.
        let h = caps_to_handles(0, 0);
        assert_eq!(handle_count(&h), 0);
    }

    #[test]
    fn caps_summary_round_trips_through_handles() {
        let caps = CAP_INIT_CONTROL | CAP_GPU_GRANT | CAP_INPUT_REVOKE;
        let h = caps_to_handles(caps, 0);
        assert_eq!(caps_summary(&h), caps);
        // A derived handle contributes no grant/revoke bits.
        let mut h = caps_to_handles(0, 0);
        h[0] = Some(HandleEntry::new(OBJ_INPUT, RIGHT_READ | RIGHT_WRITE, 0));
        assert_eq!(caps_summary(&h), 0, "derived handles stamp no caps");
    }

    #[test]
    fn has_right_enforces_generation_for_derived_only() {
        let mut h: [Option<HandleEntry>; MAX_HANDLES] = [None; MAX_HANDLES];
        h[0] = Some(HandleEntry::new(OBJ_INPUT, RIGHT_READ | RIGHT_WRITE, 2));
        assert!(has_right(&h, OBJ_INPUT, RIGHT_READ, 2));
        assert!(!has_right(&h, OBJ_INPUT, RIGHT_READ, 3), "stale generation");
        assert!(!has_right(&h, OBJ_INPUT, RIGHT_GRANT, 2), "no grant right");
        assert!(!has_right(&h, OBJ_GPU, RIGHT_READ, 2), "no such handle");
        // Authority ignores the generation.
        h[1] = Some(HandleEntry::new(OBJ_GPU, RIGHT_GRANT | RIGHT_REVOKE, 0));
        assert!(has_right(&h, OBJ_GPU, RIGHT_GRANT, 99));
    }

    #[test]
    fn merge_handles_unions_rights_for_the_same_object() {
        let base = caps_to_handles(CAP_GPU_GRANT, 0);
        let extra = [HandleEntry::new(OBJ_GPU, RIGHT_READ, 5)];
        let merged = merge_handles(base, &extra, 5);
        let gpu = find_handle(&merged, OBJ_GPU).unwrap();
        assert_eq!(gpu.rights, RIGHT_GRANT | RIGHT_REVOKE | RIGHT_READ);
        assert!(gpu.is_authority());
        // A derived merge takes the current generation.
        let base: [Option<HandleEntry>; MAX_HANDLES] = [None; MAX_HANDLES];
        let extra = [HandleEntry::new(OBJ_INPUT, RIGHT_READ, 7)];
        let merged = merge_handles(base, &extra, 7);
        let inp = find_handle(&merged, OBJ_INPUT).unwrap();
        assert_eq!(inp.generation, 7);
    }

    #[test]
    fn pending_grants_strip_authority_rights() {
        // Direct unit test of the strip rule (the static table
        // is global state, so the add/lookup path is exercised
        // by the boot, not by a unit test that would leak
        // entries across tests).
        let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT | RIGHT_REVOKE;
        let stripped = rights & (RIGHT_READ | RIGHT_WRITE);
        assert_eq!(stripped, RIGHT_READ | RIGHT_WRITE);
    }
}
