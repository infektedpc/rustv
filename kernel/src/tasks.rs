//! Tasks and the per-hart scheduler (M3).
//!
//! The design is built around the lesson of the old tree's 14
//! diag rounds, where a yield-path fault (`ra == sepc == a
//! scheduler pointer`, then a stack address) was never fully
//! explained. The rules that shape this module:
//!
//! 1. **Interrupts stay DISABLED through the whole
//!    yield/switch/unwind path.** `switch()` never enables SIE.
//!    SIE is re-enabled only by the final `sret` into userspace
//!    (the trap frame's `sstatus` has SPIE=1). There is no
//!    SIE=1 kernel unwind anywhere in this tree.
//! 2. **No re-entrant trap-frame overwrite.** The trap entry
//!    pushes one fresh frame per trap on the *current task's*
//!    kernel stack (`sscratch` points at the per-hart control
//!    block, which names that stack — see below). A nested trap
//!    cannot land while SIE is off, and the frame belongs to the
//!    task that trapped, so no handler can overwrite another
//!    task's frame.
//! 3. **No diagnostic check macros in the hot path.** The
//!    switch is 26 instructions and nothing else.
//! 4. **Tasks never migrate.** One scheduler per hart; a task is
//!    created on a hart and stays there. There is no shared
//!    runqueue and no cross-hart scheduler access.
//!
//! ## `sscratch` discipline
//!
//! While a task runs in U-mode, `sscratch` points at the
//! per-hart control block [`HartCb`] — **not** at a trap frame:
//!
//! ```text
//! HartCb { kstack_top, hart_id }
//! ```
//!
//! The trap entry (U-mode path) reads `sscratch` to find the
//! kernel stack top and the hart id, then loads `tp` from the
//! block. `switch_to` (below) sets `kstack_top` to the target
//! task's stack top and points `sscratch` at the block before
//! calling `switch()`; the trap exit path re-points `sscratch`
//! at the block before every `sret` into U-mode. `kstack_top`
//! only changes in `switch_to`, which runs with SIE off, so it
//! is stable while a task runs in U-mode.
//!
//! ## Context switch
//!
//! [`Context`] holds one word: the stack pointer. `switch()`
//! saves `ra` and `s0`–`s11` (13 words, 104 bytes) on the
//! current stack, stores `sp` into `from->sp`, loads `sp` from
//! `to->sp`, restores the 13 words, and `ret`s. It does not
//! save `a0`–`a7` or `t0`–`t6`: the caller (the trap handler)
//! holds nothing live in them across the call — the Rust
//! compiler treats `switch()` as an ordinary `extern "C"` call
//! and preserves what it needs in callee-saved registers or on
//! the stack, both of which `switch()` restores. The code after
//! a `switch()` call therefore resumes in the *target* task's
//! context with the target's saved state, which is exactly the
//! continuation that task left behind.
//!
//! `switch()` is only called from the trap handler, as its last
//! action. `enter()` is the load-only half: it abandons the
//! current stack without saving it, used only when the current
//! task has exited and will never resume.
//!
//! ## First entry
//!
//! A new user task's kernel stack is fabricated at creation:
//! a trap frame (pre-filled with `sepc` = entry, `regs[2]` =
//! user sp, `sstatus` = `0x40020` — SPP=U, SPIE=1, SUM=1) sits
//! directly below a switch frame whose `ra` is the
//! [`user_entry_stub`] and whose `s11` is the frame pointer.
//! The first `switch()` to the task pops the switch frame and
//! `ret`s into the stub, which loads `sepc`/`sstatus`/`sp` (and
//! `gp`/`tp`, both 0) from the frame and `sret`s into U-mode.
//!
//! ## Scheduler access
//!
//! The per-hart schedulers are plain `static mut` — no lock.
//! They are only touched with SIE off (trap context, or boot
//! before interrupts go on) and only from the owning hart, so
//! no lock is needed and no lock can deadlock in a fault path.
//! The host tests drive [`Scheduler`] directly; the statics
//! are only used on the target.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use crate::heap::SpinLock;
use crate::trap::{TrapFrame, TRAP_FRAME_SIZE, USER_ENTRY_SSTATUS};

/// Number of harts the scheduler is sized for (matches `smp`).
pub const MAX_HARTS: usize = 8;

/// Size of one task's kernel stack (16 KiB).
pub const KSTACK_SIZE: usize = 16 * 1024;
/// Size of the switch frame `switch()` saves/restores:
/// `ra` + `s0`–`s11` = 13 words.
pub const SWITCH_FRAME_SIZE: usize = 13 * 8;
/// Offset of `ra` in the switch frame.
pub const SWITCH_RA_OFFSET: usize = 0;
/// Offset of `s11` in the switch frame. On first entry it
/// carries the trap-frame pointer for the user-entry stub.
pub const SWITCH_S11_OFFSET: usize = 12 * 8;

/// First userspace pid. Pids 0, 1, 2 are reserved for the
/// kernel's own tasks (idle, worker-a, worker-b in the old
/// tree's numbering); userspace starts at 3.
pub const FIRST_USER_PID: u32 = 3;

/// A queued mailbox message (M6, R4): the payload plus the
/// kernel-stamped envelope. The stamp is made at SEND time
/// (the sender's pid and its capability summary, computed
/// from the sender's handle table) and travels with the
/// message — across harts, through the remote queue — so the
/// receiver can trust it without the sender ever touching it.
/// Kernel-sent messages (exit notifications) carry
/// `sender_pid = 0` and no caps.
#[derive(Debug, Clone)]
pub struct QueuedMsg {
    pub sender_pid: u32,
    pub sender_caps: u32,
    pub payload: Vec<u8>,
}

impl QueuedMsg {
    /// Build a stamped message from `sender`.
    pub fn stamped(sender_pid: u32, sender_caps: u32, payload: Vec<u8>) -> Self {
        Self {
            sender_pid,
            sender_caps,
            payload,
        }
    }

    /// A kernel-sent message (exit notification): sender 0.
    pub fn kernel(payload: Vec<u8>) -> Self {
        Self {
            sender_pid: 0,
            sender_caps: 0,
            payload,
        }
    }
}

/// Maximum messages in one task's mailbox (old tree's bound).
pub const MAILBOX_CAP: usize = 8;
/// Maximum bytes in one mailbox message (old tree's bound).
pub const MAILBOX_MSG_MAX: usize = 256;

/// Kernel context: the saved stack pointer. The callee-saved
/// registers live in the switch frame on the stack, not here.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Context {
    /// Stack pointer: points at the saved switch frame
    /// (`[ra, s0..s11]`) at the bottom of the kernel stack.
    pub sp: usize,
}

impl Context {
    pub const fn new(sp: usize) -> Self {
        Self { sp }
    }
}

/// Per-hart control block: what `sscratch` points at while a
/// task runs on this hart. 24 bytes, `repr(C)`, so the trap
/// entry can load its fields with fixed offsets (`kstack_top`
/// at 0, `hart_id` at 8, `scratch1` at 16).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HartCb {
    /// Top of the kernel stack the next U-mode trap uses.
    pub kstack_top: usize,
    /// This hart's id.
    pub hart_id: usize,
    /// Scratch slot: the trap entry parks the interrupted `t1`
    /// here (the interrupted `t0` is parked in `sscratch`
    /// itself by the entry's first instruction).
    pub scratch1: usize,
}

impl HartCb {
    pub const fn new(hart_id: usize) -> Self {
        Self {
            kstack_top: 0,
            hart_id,
            scratch1: 0,
        }
    }
}

/// What a task is doing, as far as the scheduler is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// Ready to run.
    Ready,
    /// Currently running on its hart.
    Running,
    /// Blocked in `msg_recv` with an empty mailbox.
    BlockedRecv,
}

/// Maximum open files per task (fds 0/1/2 are stdin/stdout/
/// stderr; files open from fd 3 up).
pub const MAX_FDS: usize = 8;

/// A task: a userspace program (or, later, a kernel worker)
/// running on one hart.
pub struct Task {
    pub pid: u32,
    pub name: &'static str,
    pub state: TaskState,
    /// Kernel stack (owned; freed when the task is reaped after
    /// exit). 16 KiB, heap-allocated with `new_zeroed` — never
    /// materialised on the caller's stack (the old tree's
    /// boot-stack overflow lesson).
    pub kstack: alloc::boxed::Box<[u8; KSTACK_SIZE]>,
    /// Top of the kernel stack (`kstack` base + `KSTACK_SIZE`).
    pub kstack_top: usize,
    /// Saved kernel context (switch frame pointer).
    pub ctx: Context,
    /// Trap frame for this task. Lives at
    /// `kstack_top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE`.
    /// Pre-filled at creation; also the frame a blocked
    /// `msg_recv` waits on (see `blocked_frame`).
    pub trap_frame: *mut TrapFrame,
    /// Memory regions the task may access, as `(start, end)`
    /// pairs (start inclusive, end exclusive). Syscall buffers
    /// must lie entirely inside one region.
    pub regions: Vec<(usize, usize)>,
    /// Dying (M6): set by `SYS_TERMINATE` on another hart's
    /// behalf. The task is terminated by its OWN hart at the
    /// next scheduling point (`schedule()` checks this flag
    /// first) — never from another hart, and never while it is
    /// executing. The killer only sets the flag; the victim's
    /// own hart does the termination.
    pub dying: bool,
    /// Mailbox: queued messages, oldest first. Each entry
    /// carries the kernel-stamped envelope (M6, R4); the raw
    /// `msg_recv` returns the payload only, the stamped recv
    /// returns the whole envelope.
    pub mailbox: VecDeque<QueuedMsg>,
    /// Capability handles (M6, R3): `(ObjectRef, RightsMask,
    /// Generation)` entries, attached at spawn (table defaults
    /// + spawn caps + pending grants) and by the seat's grants.
    pub handles: [Option<crate::handles::HandleEntry>; crate::handles::MAX_HANDLES],
    /// The trap frame of a blocked `msg_recv` call. When a
    /// sender unblocks this task, the receiver completes its
    /// own `recv` from the mailbox on resume — the sender never
    /// writes this frame.
    pub blocked_frame: *mut TrapFrame,
    /// Open files: fds 0/1/2 are the standard streams (never
    /// held here — they are the UART and the fd table only
    /// starts at 3); a file opened by `open()` occupies the
    /// lowest free slot from 3 up. `None` is a free slot.
    pub fds: [Option<crate::fs::OpenFile>; MAX_FDS],
    /// Exit code, once the task has exited.
    pub exit_code: Option<i32>,
}

// A task's raw frame pointers are only dereferenced by the
// owning hart with SIE off (trap context). The task itself is
// moved between the scheduler's lists on that hart only.
unsafe impl Send for Task {}

impl Task {
    /// Create a user task with a fabricated kernel stack: a
    /// pre-filled trap frame below a switch frame whose `ra` is
    /// the user-entry stub and whose `s11` is the frame pointer.
    /// `stub` is the address of `user_entry_stub` (0 on the
    /// host, where the stub does not exist and is never called).
    /// `regions` are the task's mapped memory ranges.
    pub fn new_for_user(
        pid: u32,
        name: &'static str,
        entry: u64,
        user_sp: u64,
        stub: usize,
        regions: Vec<(usize, usize)>,
    ) -> Self {
        // Zeroed heap allocation: a 16 KiB stack must never be
        // built on the caller's stack.
        let kstack: alloc::boxed::Box<[u8; KSTACK_SIZE]> =
            unsafe { alloc::boxed::Box::new_zeroed().assume_init() };
        let base = kstack.as_ptr() as usize;
        let top = base + KSTACK_SIZE;
        let frame_ptr = top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE;
        let switch_ptr = top - SWITCH_FRAME_SIZE;
        // Pre-fill the trap frame: entry point, user stack,
        // sstatus SPP=U/SPIE=1/SUM=1; everything else zero
        // (notably gp/tp = 0 — the programs use neither).
        // SAFETY: `frame_ptr` is inside the freshly allocated
        // stack, 288-byte aligned to the frame layout, and the
        // stack is owned by this task.
        unsafe {
            let frame = &mut *(frame_ptr as *mut TrapFrame);
            frame.sepc = entry;
            frame.regs[2] = user_sp;
            frame.sstatus = USER_ENTRY_SSTATUS;
            // Fabricate the switch frame: ra = stub, s0..s10 = 0,
            // s11 = the trap-frame pointer.
            let sw = switch_ptr as *mut usize;
            sw.add(SWITCH_RA_OFFSET / 8).write(stub);
            sw.add(SWITCH_S11_OFFSET / 8).write(frame_ptr);
        }
        Self {
            pid,
            name,
            state: TaskState::Ready,
            kstack,
            kstack_top: top,
            ctx: Context::new(switch_ptr),
            trap_frame: frame_ptr as *mut TrapFrame,
            regions,
            dying: false,
            mailbox: VecDeque::new(),
            handles: [None; crate::handles::MAX_HANDLES],
            blocked_frame: core::ptr::null_mut(),
            fds: [None; MAX_FDS],
            exit_code: None,
        }
    }

    /// True when `[ptr, ptr+len)` lies entirely inside one of
    /// this task's regions.
    pub fn buffer_ok(&self, ptr: usize, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let end = match ptr.checked_add(len) {
            Some(e) => e,
            None => return false,
        };
        self.regions
            .iter()
            .any(|&(s, e)| ptr >= s && end <= e)
    }
}

/// What the scheduler decided the current task should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleAction {
    /// Keep running the current task (it is the only Ready one).
    Stay,
    /// Switch to this pid.
    SwitchTo(u32),
    /// No Ready task: switch back to the idle context.
    Idle,
}

/// One hart's runqueue. Tasks never migrate: a task is created
/// on a hart and stays in that hart's scheduler until it exits.
pub struct Scheduler {
    /// All live tasks on this hart (Ready, Running, BlockedRecv).
    pub tasks: Vec<Task>,
    /// Pid of the running task, if any.
    pub current: Option<u32>,
    /// Next pid to hand out.
    pub next_pid: u32,
    /// Pid last picked (round-robin anchor).
    pub last_scheduled: u32,
    /// Saved context of the idle park loop (the trap handler's
    /// stack, saved by the handler's `switch()` call).
    pub idle_ctx: Context,
    /// Exited tasks whose kernel stacks are freed by the next
    /// `reap_dead` (called at the top of `schedule`).
    pub dead: Vec<Task>,
}

impl Scheduler {
    pub const fn new() -> Self {
        Self {
            tasks: Vec::new(),
            current: None,
            next_pid: FIRST_USER_PID,
            last_scheduled: 0,
            idle_ctx: Context::new(0),
            dead: Vec::new(),
        }
    }

    /// Hand out the next pid.
    pub fn alloc_pid(&mut self) -> u32 {
        let pid = self.next_pid;
        self.next_pid += 1;
        pid
    }

    /// Add a task to the runqueue.
    pub fn add_task(&mut self, task: Task) {
        self.tasks.push(task);
    }

    /// The task with `pid`, if it is live on this hart.
    pub fn task(&self, pid: u32) -> Option<&Task> {
        self.tasks.iter().find(|t| t.pid == pid)
    }

    /// The task with `pid`, mutably.
    pub fn task_mut(&mut self, pid: u32) -> Option<&mut Task> {
        self.tasks.iter_mut().find(|t| t.pid == pid)
    }

    /// True when `pid` is a live task on this hart.
    pub fn is_live_pid(&self, pid: u32) -> bool {
        self.task(pid).is_some()
    }

    /// The next Ready pid in round-robin order after
    /// `last_scheduled` (wrapping to the lowest Ready pid).
    /// `None` when no task is Ready.
    pub fn pick_next(&self) -> Option<u32> {
        let mut best: Option<u32> = None;
        for t in &self.tasks {
            if t.state != TaskState::Ready {
                continue;
            }
            if t.pid > self.last_scheduled {
                match best {
                    Some(b) if b < t.pid && b > self.last_scheduled => {}
                    _ => best = Some(t.pid),
                }
            }
        }
        if best.is_none() {
            // Wrap: the lowest Ready pid.
            for t in &self.tasks {
                if t.state == TaskState::Ready {
                    return Some(t.pid);
                }
            }
        }
        best
    }

    /// Decide what the current task should do. The caller has
    /// already updated the current task's state (Ready on yield
    /// / timer, BlockedRecv on an empty `msg_recv`, moved to
    /// `dead` on exit).
    pub fn decide(&mut self) -> ScheduleAction {
        match self.pick_next() {
            None => ScheduleAction::Idle,
            Some(pid) if Some(pid) == self.current => ScheduleAction::Stay,
            Some(pid) => ScheduleAction::SwitchTo(pid),
        }
    }

    /// Move the task with `pid` to the dead list (its stack is
    /// freed by the next `reap_dead`). The task is no longer
    /// schedulable; `current` is cleared when it was running.
    /// The global directory entry goes away with it, so a
    /// cross-hart lookup can never find a dead pid.
    pub fn move_to_dead(&mut self, pid: u32) {
        let Some(idx) = self.tasks.iter().position(|t| t.pid == pid) else {
            return;
        };
        let task = self.tasks.remove(idx);
        if self.current == Some(pid) {
            self.current = None;
        }
        unregister_task(pid);
        // The name aliases go away with it (M6, R2).
        crate::names::unregister_pid(pid);
        self.dead.push(task);
    }

    /// Remove the task with `pid` outright (no dead list, no
    /// reaping — the caller owns the consequences). Only for
    /// the spawn path's rollback when the global directory is
    /// full: the task never ran, so nothing references it.
    pub fn remove_task(&mut self, pid: u32) {
        if let Some(idx) = self.tasks.iter().position(|t| t.pid == pid) {
            self.tasks.remove(idx);
        }
        if self.current == Some(pid) {
            self.current = None;
        }
    }

    /// Free every dead task's kernel stack and mailbox.
    pub fn reap_dead(&mut self) {
        self.dead.clear();
    }

    /// Raw pointer to the context of `pid` (for `switch()`).
    /// The pointer stays valid until the scheduler mutates its
    /// task list; the caller switches with SIE off and mutates
    /// nothing in between.
    pub fn ctx_ptr(&mut self, pid: u32) -> *mut Context {
        match self.task_mut(pid) {
            Some(t) => &mut t.ctx as *mut Context,
            None => core::ptr::null_mut(),
        }
    }

    /// Raw pointer to the trap frame of `pid`.
    pub fn frame_ptr(&self, pid: u32) -> *mut TrapFrame {
        match self.task(pid) {
            Some(t) => t.trap_frame,
            None => core::ptr::null_mut(),
        }
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

/// The per-hart schedulers. Plain `static mut`, no lock: only
/// touched with SIE off, only from the owning hart.
static mut SCHEDULERS: [Scheduler; MAX_HARTS] = [const { Scheduler::new() }; MAX_HARTS];

/// The per-hart control blocks (`sscratch` targets).
static mut HART_CB: [HartCb; MAX_HARTS] = [HartCb::new(0); MAX_HARTS];

/// The scheduler for `hart`. Call only with SIE off, from the
/// owning hart.
pub fn scheduler(hart: usize) -> &'static mut Scheduler {
    debug_assert!(hart < MAX_HARTS);
    unsafe { &mut SCHEDULERS[hart] }
}

// ---------------------------------------------------------------------
// Global task directory (M5).
//
// The per-hart schedulers are only safe to touch from their
// owning hart, so cross-hart questions — "which hart runs pid
// N?", "how many tasks does hart H have?", "list every live
// task" — need a second structure that any hart may read. The
// directory is that structure: one entry per live task, behind
// a spinlock, updated only at spawn (register) and at exit
// (unregister, inside `move_to_dead`). It never holds a
// reference into a scheduler, so it cannot dangle; a lookup
// that races an exit either finds the task (it was live at the
// lookup) or does not (it had already died) — both are correct
// answers for a pid that may exit concurrently.
//
// Lock discipline: the directory lock is a LEAF — no other lock
// is ever taken while it is held (the mailbox counters are
// atomics, and every caller drops the directory guard before
// touching a scheduler or the remote-mail queue). The only
// lock that may nest under it is the heap lock (allocation
// inside `task_list_entries`), which itself never takes
// another lock.
// ---------------------------------------------------------------------

/// Maximum live tasks the directory tracks. The kernel runs
/// five userspace programs plus spawns; 64 leaves room.
pub const MAX_DIR_ENTRIES: usize = 64;

/// One live task, as the rest of the kernel sees it from
/// another hart: its pid, its home hart, and its name.
#[derive(Debug, Clone, Copy)]
pub struct DirEntry {
    pub pid: u32,
    pub hart: usize,
    pub name: &'static str,
}

/// The directory: slot `i` holds one live task, or `None`.
static TASK_DIR: SpinLock<[Option<DirEntry>; MAX_DIR_ENTRIES]> =
    SpinLock::new([None; MAX_DIR_ENTRIES]);

/// Queued-mailbox length per directory slot (index-aligned
/// with `TASK_DIR`). Only the owning hart ever mutates a
/// slot's counter — pushes and pops both happen on the task's
/// home hart — so cross-hart readers see a value that is at
/// most one delivery stale, which the delivery path re-checks.
/// A slot's counter is zeroed when the slot is freed.
static MAILBOX_LEN: [AtomicUsize; MAX_DIR_ENTRIES] =
    [const { AtomicUsize::new(0) }; MAX_DIR_ENTRIES];

/// The global pid counter. Pids used to come from the
/// per-hart scheduler (`alloc_pid`, each starting at 3) — a
/// second hart spawning would have handed out pid 3 twice.
/// Every spawn now takes its pid here, so pids are unique
/// across harts. (The per-hart `alloc_pid` stays for the host
/// tests; the target spawn path no longer uses it.)
static NEXT_PID: AtomicU32 = AtomicU32::new(FIRST_USER_PID);

/// Hand out the next globally unique pid.
pub fn alloc_pid_global() -> u32 {
    NEXT_PID.fetch_add(1, Ordering::Relaxed)
}

/// Register a live task in the directory. Returns its slot,
/// or `None` when the directory is full (the spawn path rolls
/// the task back and returns `-ENOMEM`).
pub fn register_task(pid: u32, hart: usize, name: &'static str) -> Option<usize> {
    let mut dir = TASK_DIR.lock();
    for (slot, entry) in dir.iter_mut().enumerate() {
        if entry.is_none() {
            *entry = Some(DirEntry { pid, hart, name });
            MAILBOX_LEN[slot].store(0, Ordering::Relaxed);
            return Some(slot);
        }
    }
    None
}

/// Remove `pid` from the directory (exit path). Its mailbox
/// counter goes back to zero with the slot.
pub fn unregister_task(pid: u32) {
    let mut dir = TASK_DIR.lock();
    for (slot, entry) in dir.iter_mut().enumerate() {
        if entry.is_some_and(|e| e.pid == pid) {
            *entry = None;
            MAILBOX_LEN[slot].store(0, Ordering::Relaxed);
            return;
        }
    }
}

/// The home hart of `pid`, if it is live anywhere.
pub fn task_hart(pid: u32) -> Option<usize> {
    TASK_DIR.lock().iter().flatten().find(|e| e.pid == pid).map(|e| e.hart)
}

/// The pid of the live task whose spawn-table name is `name`,
/// if any (M6, R2 — the second layer of `lookup_name`, so
/// old programs resolve by name without registering).
pub fn task_pid_by_name(name: &str) -> Option<u32> {
    TASK_DIR
        .lock()
        .iter()
        .flatten()
        .find(|e| e.name == name)
        .map(|e| e.pid)
}

/// True when `pid` is live on any hart.
pub fn is_live_pid_any(pid: u32) -> bool {
    task_hart(pid).is_some()
}

/// How many live tasks `hart` currently runs (for the balance
/// policy). A directory scan, not a scheduler read — any hart
/// may call it.
pub fn live_count_on(hart: usize) -> usize {
    TASK_DIR
        .lock()
        .iter()
        .flatten()
        .filter(|e| e.hart == hart)
        .count()
}

/// Queued-mailbox length of `pid`, if it is live. Cross-hart
/// readers see a value at most one delivery stale.
pub fn mailbox_len(pid: u32) -> Option<usize> {
    let dir = TASK_DIR.lock();
    let slot = dir.iter().position(|e| e.is_some_and(|e| e.pid == pid))?;
    Some(MAILBOX_LEN[slot].load(Ordering::Relaxed))
}

/// Record one message queued into `pid`'s mailbox (called by
/// the owning hart, on push).
pub fn note_mailbox_push(pid: u32) {
    let dir = TASK_DIR.lock();
    if let Some(slot) = dir.iter().position(|e| e.is_some_and(|e| e.pid == pid)) {
        MAILBOX_LEN[slot].fetch_add(1, Ordering::Relaxed);
    }
}

/// Record one message taken out of `pid`'s mailbox (called by
/// the owning hart, on pop).
pub fn note_mailbox_pop(pid: u32) {
    let dir = TASK_DIR.lock();
    if let Some(slot) = dir.iter().position(|e| e.is_some_and(|e| e.pid == pid)) {
        MAILBOX_LEN[slot].fetch_sub(1, Ordering::Relaxed);
    }
}

/// Live tasks as `(pid, name[16])` pairs, pid order — the
/// `task_list` syscall's view. Built from the directory, so
/// it lists tasks on every hart without touching another
/// hart's scheduler (the M4 version iterated the schedulers
/// directly, which is a data race once tasks spread).
pub fn task_list_entries() -> Vec<(u32, [u8; 16])> {
    let mut entries: Vec<(u32, [u8; 16])> = Vec::new();
    {
        let dir = TASK_DIR.lock();
        for e in dir.iter().flatten() {
            let mut name = [0u8; 16];
            let bytes = e.name.as_bytes();
            let n = bytes.len().min(16);
            name[..n].copy_from_slice(&bytes[..n]);
            entries.push((e.pid, name));
        }
    }
    entries.sort_by_key(|(pid, _)| *pid);
    entries
}

// ---------------------------------------------------------------------
// Load balancing (M5).
//
// Placement happens at spawn only: a new task goes to the
// least-loaded hart among the harts that are up, ties broken
// to the lowest hart id. Tasks never migrate after placement,
// and never mid-quantum — the scheduler's per-hart rule
// stands. The policy is a pure function over (up mask,
// per-hart counts) so the host tests can pin it; the wrapper
// gathers the live state.
// ---------------------------------------------------------------------

/// Pick the spawn hart: the least-loaded hart in `up_mask`
/// (bit `h` = hart `h` is up), ties to the lowest id.
/// `counts[h]` is hart `h`'s live task count. `preferred` is
/// the fallback when no hart is up (the host, or a boot before
/// bring-up) — it is also the tie-break anchor only in the
/// sense that an empty mask means "no information".
pub const fn pick_spawn_hart(
    preferred: usize,
    up_mask: u64,
    counts: &[usize; MAX_HARTS],
) -> usize {
    let mut best: Option<usize> = None;
    let mut best_count = usize::MAX;
    let mut h = 0;
    while h < MAX_HARTS {
        if up_mask & (1u64 << h) != 0 {
            let c = counts[h];
            if c < best_count {
                best = Some(h);
                best_count = c;
            }
        }
        h += 1;
    }
    match best {
        Some(h) => h,
        None => preferred,
    }
}

/// Pick the spawn hart from the live state: the least-loaded
/// hart that has reported in. Call at spawn time, from the
/// spawning hart.
pub fn balance_hart(preferred: usize) -> usize {
    let mask = crate::smp::up_mask();
    let mut counts = [0usize; MAX_HARTS];
    for (h, c) in counts.iter_mut().enumerate() {
        *c = live_count_on(h);
    }
    pick_spawn_hart(preferred, mask, &counts)
}

/// Address of hart `hart`'s control block.
pub fn hart_cb_addr(hart: usize) -> usize {
    core::ptr::addr_of!(HART_CB) as usize + hart * core::mem::size_of::<HartCb>()
}

/// Initialise hart `hart`'s control block (boot, before any
/// userspace runs) and point `sscratch` at it. `kstack_top`
/// starts at 0 — `switch_to` sets it to the target task's stack
/// top before the first U-mode entry, and it only changes there.
/// Called from `init_stvec`, which runs on every hart.
pub fn init_hart(hart: usize) {
    init_hart_cb(hart);
    set_sscratch(hart);
}

/// Initialise hart `hart`'s control block (boot, before any
/// userspace runs). `kstack_top` starts at 0 — `switch_to`
/// sets it to the target task's stack top before the first
/// U-mode entry, and it only changes there.
pub fn init_hart_cb(hart: usize) {
    unsafe {
        HART_CB[hart] = HartCb::new(hart);
    }
}

/// Point `sscratch` at hart `hart`'s control block. Called by
/// the trap handler before returning, by `switch_to` before
/// `switch()`, and by `exit_to` before `enter()`. riscv64 only;
/// on the host it is a no-op (there is no `sscratch`).
pub fn set_sscratch(hart: usize) {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!(
            "csrw sscratch, {cb}",
            cb = in(reg) hart_cb_addr(hart),
        );
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = hart;
}

/// Point `sscratch` at hart `hart`'s control block and set the
/// block's `kstack_top` to the stack the next U-mode trap
/// should use. Called by `switch_to` before `switch()` (and by
/// the trap exit path before `sret` into U-mode). riscv64 only;
/// on the host it just records the value.
pub fn set_hart_cb(hart: usize, kstack_top: usize) {
    unsafe {
        HART_CB[hart].kstack_top = kstack_top;
    }
    set_sscratch(hart);
}

/// Save the callee-saved registers, switch stacks, restore the
/// target's callee-saved registers, and return into the target.
/// `from->sp` is written before `to->sp` is loaded, so the
/// caller's context is saved even if `from == to` is never a
/// case the scheduler produces (it always switches between
/// distinct contexts).
///
/// # Safety
///
/// `from` and `to` must point at live `Context`s whose stacks
/// hold valid switch frames (`[ra, s0..s11]`), and the call
/// must happen with SIE off, from the trap handler, as its last
/// action. The `to` context must belong to a task (or the idle
/// loop) on the calling hart.
#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
pub unsafe extern "C" fn switch(from: *mut Context, to: *const Context) {
    core::arch::naked_asm!(
        "addi sp, sp, -104",
        "sd ra, 0(sp)",
        "sd s0, 8(sp)",
        "sd s1, 16(sp)",
        "sd s2, 24(sp)",
        "sd s3, 32(sp)",
        "sd s4, 40(sp)",
        "sd s5, 48(sp)",
        "sd s6, 56(sp)",
        "sd s7, 64(sp)",
        "sd s8, 72(sp)",
        "sd s9, 80(sp)",
        "sd s10, 88(sp)",
        "sd s11, 96(sp)",
        "sd sp, 0(a0)",
        "ld sp, 0(a1)",
        "ld ra, 0(sp)",
        "ld s0, 8(sp)",
        "ld s1, 16(sp)",
        "ld s2, 24(sp)",
        "ld s3, 32(sp)",
        "ld s4, 40(sp)",
        "ld s5, 48(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "addi sp, sp, 104",
        "ret",
    );
}

/// Load `to`'s context without saving the current one. The
/// caller never resumes on this stack. Used only when the
/// current task has exited.
///
/// # Safety
///
/// `to` must point at a live `Context` whose stack holds a
/// valid switch frame (`[ra, s0..s11]`), belonging to a task
/// (or the idle loop) on the calling hart, and the call must
/// happen with SIE off, from the trap handler's exit path,
/// after the current task has been moved to the dead list.
#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
pub unsafe extern "C" fn enter(to: *const Context) -> ! {
    core::arch::naked_asm!(
        "ld sp, 0(a0)",
        "ld ra, 0(sp)",
        "ld s0, 8(sp)",
        "ld s1, 16(sp)",
        "ld s2, 24(sp)",
        "ld s3, 32(sp)",
        "ld s4, 40(sp)",
        "ld s5, 48(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "addi sp, sp, 104",
        "ret",
    );
}

/// The trap handler's last action: reap dead stacks, pick the
/// next task, and switch to it (or back to idle). Returns only
/// when the current task keeps running; on a switch, control
/// resumes in the target task's handler continuation instead.
/// Call only from the trap handler, with SIE off. The current
/// task must still be live (yield / timer / block paths) — the
/// exit path uses `exit_to` instead, because a dead task has no
/// context to save into.
#[cfg(target_arch = "riscv64")]
pub fn schedule(hart: usize) {
    let s = scheduler(hart);
    s.reap_dead();
    // A task marked dying (`SYS_TERMINATE`) is terminated
    // here, on its OWN hart, at a scheduling point — the first
    // thing `schedule()` does, before `decide()` can re-select
    // it. The killer (another hart) only set the flag; this
    // hart does the termination, so the victim is never freed
    // while it is executing, and its stack is never touched
    // from another hart. The exit code 137 is the Unix
    // killed-by-SIGKILL convention, so init (and `initctl
    // status`) can tell a kill from a crash. This mirrors
    // `terminate_current`, but for a task that is not the
    // caller — the current task IS the victim here, since
    // `schedule()` runs in its trap context.
    if let Some(pid) = s.current {
        if s.task(pid).is_some_and(|t| t.dying) {
            crate::syscall::notify_exit(hart, pid, 137);
            // Fresh borrow (the outer `s` is not used after
            // this — the codebase's shadowing pattern).
            let s = scheduler(hart);
            s.move_to_dead(pid);
            exit_to(hart);
        }
    }
    // The context to save the current stack into: the task that
    // trapped, or the idle context when the park loop was
    // interrupted. (A raw pointer: `decide()` below borrows the
    // scheduler mutably, but it never reallocates the task list,
    // so the pointer stays valid until the switch.)
    let from: *mut Context = match s.current {
        Some(pid) => s.ctx_ptr(pid),
        None => &mut s.idle_ctx as *mut Context,
    };
    let action = s.decide();
    match action {
        ScheduleAction::Stay => {
            // The current task keeps running: back to Running
            // (the caller marked it Ready before deciding).
            let s = scheduler(hart);
            if let Some(pid) = s.current {
                if let Some(t) = s.task_mut(pid) {
                    t.state = TaskState::Running;
                }
            }
        }
        ScheduleAction::SwitchTo(pid) => {
            let s = scheduler(hart);
            s.last_scheduled = pid;
            s.current = Some(pid);
            if let Some(t) = s.task_mut(pid) {
                t.state = TaskState::Running;
            }
            let to = s.ctx_ptr(pid);
            let kstack_top = s.task(pid).map(|t| t.kstack_top).unwrap_or(0);
            set_hart_cb(hart, kstack_top);
            unsafe { switch(from, to) }
        }
        ScheduleAction::Idle => {
            // No Ready task. When the trap interrupted the idle
            // loop itself (`current` is None), the idle context
            // IS the interrupted context — switching it to
            // itself is a no-op round trip, so return instead.
            // (A secondary hart with no tasks takes this path
            // on every timer tick; the round trip would be pure
            // waste.) When a task was running and went Idle
            // (it blocked), the switch below is real: the
            // task's context is saved and the idle loop resumes.
            if scheduler(hart).current.is_none() {
                return;
            }
            let s = scheduler(hart);
            s.current = None;
            let to = &mut s.idle_ctx as *mut Context;
            unsafe { switch(from, to) }
        }
    }
}

/// Abandon the current task (it has exited) and resume the next
/// task (or idle). The current task's context is NOT saved — it
/// will never run again. Never returns to its caller. Call only
/// from the trap handler's exit path, with SIE off, after the
/// exiting task has been moved to the dead list. The dead
/// stacks are NOT reaped here: the handler is still running on
/// the exiting task's stack, and freeing it underneath itself
/// would let the heap hand it out before the switch. The next
/// `schedule()` call (on a live stack) reaps them.
#[cfg(target_arch = "riscv64")]
pub fn exit_to(hart: usize) -> ! {
    let s = scheduler(hart);
    let action = s.decide();
    match action {
        ScheduleAction::Stay => {
            // The exiting task was removed from the runqueue, so
            // it can never be picked; this is unreachable.
            unreachable!("exited task cannot be the next task")
        }
        ScheduleAction::SwitchTo(pid) => {
            let s = scheduler(hart);
            s.last_scheduled = pid;
            s.current = Some(pid);
            if let Some(t) = s.task_mut(pid) {
                t.state = TaskState::Running;
            }
            let to = s.ctx_ptr(pid);
            let kstack_top = s.task(pid).map(|t| t.kstack_top).unwrap_or(0);
            set_hart_cb(hart, kstack_top);
            unsafe { enter(to) }
        }
        ScheduleAction::Idle => {
            let s = scheduler(hart);
            s.current = None;
            let to = &mut s.idle_ctx as *const Context;
            // sscratch must be a valid control-block pointer
            // before the idle context can take a trap.
            set_sscratch(hart);
            unsafe { enter(to) }
        }
    }
}

/// The running task on `hart` (if any) gives the CPU up: mark
/// it Ready and run the scheduler. Called by the timer handler
/// on every tick and by the YIELD syscall. riscv64 only (it
/// switches contexts).
#[cfg(target_arch = "riscv64")]
pub fn yield_current(hart: usize) {
    let s = scheduler(hart);
    if let Some(pid) = s.current {
        if let Some(t) = s.task_mut(pid) {
            if t.state == TaskState::Running {
                t.state = TaskState::Ready;
            }
        }
    }
    schedule(hart);
}

// Host stubs: there is no second context on the host, so the
// switch orchestration cannot run there. These exist only so
// the syscall dispatcher (which calls them) compiles on the
// host for its unit tests; no host test calls them, and a call
// is a test bug — hence the panic, not a silent no-op.
#[cfg(not(target_arch = "riscv64"))]
pub fn schedule(_hart: usize) {
    panic!("schedule() has no meaning on the host (no second context)");
}

#[cfg(not(target_arch = "riscv64"))]
pub fn exit_to(_hart: usize) -> ! {
    panic!("exit_to() has no meaning on the host (no second context)");
}

#[cfg(not(target_arch = "riscv64"))]
pub fn yield_current(_hart: usize) {
    panic!("yield_current() has no meaning on the host (no second context)");
}

// Layout asserts: the switch frame and the control block are
// fixed by the assembly above and by the trap entry.
const _: () = assert!(SWITCH_FRAME_SIZE == 13 * 8);
const _: () = assert!(SWITCH_S11_OFFSET == 12 * 8);
const _: () = assert!(core::mem::size_of::<Context>() == 8);
const _: () = assert!(core::mem::size_of::<HartCb>() == 24);
const _: () = assert!(core::mem::offset_of!(HartCb, kstack_top) == 0);
const _: () = assert!(core::mem::offset_of!(HartCb, hart_id) == 8);
const _: () = assert!(core::mem::offset_of!(HartCb, scratch1) == 16);
const _: () = assert!(KSTACK_SIZE == 16 * 1024);
const _: () = assert!(TRAP_FRAME_SIZE == 288);

#[cfg(test)]
mod tests {
    use super::*;

    fn test_task(pid: u32) -> Task {
        Task::new_for_user(pid, "test", 0x8300_0000, 0x833f_fff0, 0, Vec::new())
    }

    #[test]
    fn switch_frame_layout_is_fixed() {
        assert_eq!(SWITCH_FRAME_SIZE, 104);
        assert_eq!(SWITCH_RA_OFFSET, 0);
        assert_eq!(SWITCH_S11_OFFSET, 96);
        assert_eq!(core::mem::size_of::<Context>(), 8);
        assert_eq!(core::mem::size_of::<HartCb>(), 24);
        assert_eq!(core::mem::offset_of!(HartCb, scratch1), 16);
    }

    #[test]
    fn new_user_task_fabricates_entry_frame() {
        let t = test_task(3);
        assert_eq!(t.pid, 3);
        assert_eq!(t.state, TaskState::Ready);
        assert_eq!(t.kstack_top, t.kstack.as_ptr() as usize + KSTACK_SIZE);
        // Switch frame at top - 104; its ra is the stub (0 on
        // the host) and its s11 is the trap-frame pointer.
        let sw = (t.kstack_top - SWITCH_FRAME_SIZE) as *const usize;
        unsafe {
            assert_eq!(*sw.add(SWITCH_RA_OFFSET / 8), 0);
            assert_eq!(
                *sw.add(SWITCH_S11_OFFSET / 8),
                t.kstack_top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE
            );
            assert_eq!(t.ctx.sp, t.kstack_top - SWITCH_FRAME_SIZE);
            // The trap frame below it is pre-filled.
            let f = &*(t.trap_frame as *const TrapFrame);
            assert_eq!(f.sepc, 0x8300_0000);
            assert_eq!(f.regs[2], 0x833f_fff0);
            assert_eq!(f.sstatus, USER_ENTRY_SSTATUS);
            assert_eq!(f.regs[4], 0, "tp starts at 0");
            assert_eq!(t.trap_frame as usize, t.kstack_top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE);
        }
    }

    #[test]
    fn buffer_ok_checks_one_region() {
        let mut t = test_task(3);
        t.regions = alloc::vec![(0x8300_0000, 0x8301_0000), (0x8340_0000, 0x8341_0000)];
        assert!(t.buffer_ok(0x8300_0000, 0x1000));
        assert!(t.buffer_ok(0x8300_0ff0, 0x10));
        assert!(!t.buffer_ok(0x8300_fff0, 0x20), "straddling the end is rejected");
        assert!(!t.buffer_ok(0x8300_f000, 0x400000), "spanning the gap is rejected");
        assert!(!t.buffer_ok(0x8400_0000, 0x10));
        assert!(t.buffer_ok(0x8300_0000, 0), "empty buffer is always ok");
        assert!(!t.buffer_ok(usize::MAX - 10, 20), "overflow is rejected");
    }

    #[test]
    fn pid_allocation_starts_at_3() {
        let mut s = Scheduler::new();
        assert_eq!(s.alloc_pid(), 3);
        assert_eq!(s.alloc_pid(), 4);
        assert_eq!(s.alloc_pid(), 5);
    }

    #[test]
    fn pick_next_round_robins() {
        let mut s = Scheduler::new();
        s.add_task(test_task(3));
        s.add_task(test_task(4));
        s.add_task(test_task(5));
        // First pick: the lowest Ready pid.
        assert_eq!(s.pick_next(), Some(3));
        s.last_scheduled = 3;
        assert_eq!(s.pick_next(), Some(4));
        s.last_scheduled = 4;
        assert_eq!(s.pick_next(), Some(5));
        s.last_scheduled = 5;
        assert_eq!(s.pick_next(), Some(3), "wraps to the lowest");
    }

    #[test]
    fn pick_next_skips_blocked_and_none_when_empty() {
        let mut s = Scheduler::new();
        let mut a = test_task(3);
        a.state = TaskState::BlockedRecv;
        s.add_task(a);
        s.add_task(test_task(4));
        assert_eq!(s.pick_next(), Some(4));
        s.task_mut(4).unwrap().state = TaskState::BlockedRecv;
        assert_eq!(s.pick_next(), None);
    }

    #[test]
    fn decide_stays_switches_or_idles() {
        let mut s = Scheduler::new();
        s.add_task(test_task(3));
        s.add_task(test_task(4));
        s.current = Some(3);
        s.last_scheduled = 3;
        assert_eq!(s.decide(), ScheduleAction::SwitchTo(4));
        s.current = Some(4);
        s.last_scheduled = 4;
        // Only task 4 is current; task 3 is also Ready, so the
        // round-robin wraps to 3 — not a stay.
        assert_eq!(s.decide(), ScheduleAction::SwitchTo(3));
        s.task_mut(3).unwrap().state = TaskState::BlockedRecv;
        assert_eq!(s.decide(), ScheduleAction::Stay);
        s.task_mut(4).unwrap().state = TaskState::BlockedRecv;
        assert_eq!(s.decide(), ScheduleAction::Idle);
    }

    #[test]
    fn move_to_dead_and_reap() {
        let mut s = Scheduler::new();
        s.add_task(test_task(3));
        s.add_task(test_task(4));
        s.current = Some(3);
        s.move_to_dead(3);
        assert_eq!(s.current, None);
        assert!(!s.is_live_pid(3));
        assert!(s.is_live_pid(4));
        assert_eq!(s.dead.len(), 1);
        s.reap_dead();
        assert!(s.dead.is_empty());
    }

    #[test]
    fn directory_registers_and_unregisters() {
        // The directory is global state shared with the other
        // tests in this process, so use a pid no other test
        // uses and clean up afterwards.
        assert_eq!(task_hart(900), None);
        assert!(!is_live_pid_any(900));
        assert!(register_task(900, 2, "dirtest").is_some());
        assert_eq!(task_hart(900), Some(2));
        assert!(is_live_pid_any(900));
        assert_eq!(live_count_on(2), 1);
        assert_eq!(mailbox_len(900), Some(0));
        note_mailbox_push(900);
        note_mailbox_push(900);
        assert_eq!(mailbox_len(900), Some(2));
        note_mailbox_pop(900);
        assert_eq!(mailbox_len(900), Some(1));
        unregister_task(900);
        assert_eq!(task_hart(900), None);
        assert!(!is_live_pid_any(900));
        assert_eq!(live_count_on(2), 0);
        assert_eq!(mailbox_len(900), None);
    }

    #[test]
    fn global_pids_are_unique_across_harts() {
        let a = alloc_pid_global();
        let b = alloc_pid_global();
        assert_ne!(a, b);
        assert!(a >= FIRST_USER_PID);
        assert_eq!(b, a + 1, "pids hand out sequentially");
    }

    #[test]
    fn pick_spawn_hart_takes_the_least_loaded_up_hart() {
        let counts = [2usize, 1, 0, 3, 0, 0, 0, 0];
        // Harts 0..3 up; hart 2 is the least loaded.
        assert_eq!(pick_spawn_hart(0, 0b1111, &counts), 2);
        // Tie between hart 1 and hart 2 goes to the lowest id.
        let counts = [2usize, 1, 1, 3, 0, 0, 0, 0];
        assert_eq!(pick_spawn_hart(0, 0b1111, &counts), 1);
        // Only hart 3 is up: it wins however loaded it is.
        assert_eq!(pick_spawn_hart(0, 0b1000, &counts), 3);
        // No hart up (host, or before bring-up): the fallback.
        assert_eq!(pick_spawn_hart(0, 0, &counts), 0);
        assert_eq!(pick_spawn_hart(2, 0, &counts), 2);
        // Harts above the mask are ignored even when empty.
        let counts = [5usize, 5, 5, 5, 0, 0, 0, 0];
        assert_eq!(pick_spawn_hart(0, 0b0001, &counts), 0);
    }

    #[test]
    fn task_list_entries_come_from_the_directory() {
        register_task(910, 1, "alpha").unwrap();
        register_task(911, 3, "beta").unwrap();
        let entries = task_list_entries();
        let mine: Vec<(u32, [u8; 16])> = entries
            .into_iter()
            .filter(|(pid, _)| *pid == 910 || *pid == 911)
            .collect();
        assert_eq!(mine.len(), 2);
        assert_eq!(mine[0].0, 910);
        assert_eq!(&mine[0].1[..5], b"alpha");
        assert_eq!(mine[1].0, 911);
        unregister_task(910);
        unregister_task(911);
    }
}
