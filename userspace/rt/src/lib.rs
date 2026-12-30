//! Minimal RustV userspace runtime (M6, fresh tree).
//!
//! What a program gets: `_start` (via the [`entry!`] macro —
//! it reads `StartInfo` from the initial stack, installs the
//! heap, runs `main`, exits with its code), a free-list heap
//! over the kernel-handed region, a panic handler that exits
//! with code 1, and the raw syscall wrappers.
//!
//! The kernel contract (from `kernel/src/userspace.rs`): the
//! initial user stack holds `StartInfo` at `[sp]` —
//! `[heap_base, heap_size]` — the user stack is 16 KiB ending
//! at `code_base + 4 MiB`, the heap is 64 KiB at
//! `code_base + 12 MiB`. The entry point is `_start` (the
//! linker script pins `*(.text._start)` first); `gp`/`tp` are
//! unused by programs.
//!
//! The allocator is a first-fit free list with a 16-byte
//! header and coalescing, the same shape as the kernel heap
//! but standalone (the kernel crate cannot be a dependency of
//! userspace). It never panics: allocation failure returns
//! null, and the program that runs out of its 64 KiB heap
//! gets a null from `alloc` (Rust's `alloc` failure handler
//! aborts — a program that needs more heap is a bug, not a
//! runtime decision).

#![no_std]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

pub use rustv_proto as proto;

// ---------------------------------------------------------------------
// The heap.
// ---------------------------------------------------------------------

/// One free-list node: the header sits at the start of a free
/// block; `size` covers the header plus the payload.
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

/// The heap's mutable state: a free list over `[base, base +
/// size)`. Plain data — the mutability lives in the
/// `UnsafeCell` that wraps it (see `Heap`).
struct HeapInner {
    head: *mut FreeBlock,
    base: usize,
    size: usize,
    free: usize,
}

/// The heap: the free-list state behind an `UnsafeCell`.
///
/// The cell is load-bearing, not style: a `#[global_allocator]`
/// `static` with no `UnsafeCell` anywhere in its type is
/// treated by LLVM as immutable and placed in `.rodata` — the
/// first `init`/`alloc` store then faults (store page fault,
/// `scause=0xf`), which is exactly how the M6 init died at
/// boot before this fix (`sepc=0x8500b6cc`,
/// `stval=0x8501a150`, the `ALLOCATOR` static sitting in
/// `.rodata`). With the cell, the static lands in `.data`/`.bss`
/// and the interior mutability is legal.
pub struct Heap {
    inner: core::cell::UnsafeCell<HeapInner>,
}

/// `Send`/`Sync`: userspace programs are single-threaded —
/// the allocator is only ever touched from one hart's one
/// task, so a shared reference to it cannot race. (The
/// `#[global_allocator]` static requires `Sync`.) The
/// `UnsafeCell` does not auto-implement `Sync` for this
/// struct, so the impls are manual and this comment is the
/// justification.
unsafe impl Send for Heap {}
unsafe impl Sync for Heap {}

impl Default for Heap {
    fn default() -> Self {
        Self::new()
    }
}

impl Heap {
    pub const fn new() -> Self {
        Self {
            inner: core::cell::UnsafeCell::new(HeapInner {
                head: null_mut(),
                base: 0,
                size: 0,
                free: 0,
            }),
        }
    }

    /// Install the region. Returns `false` when already
    /// installed or the region is too small for one block.
    ///
    /// # Safety
    ///
    /// The region must be writable, owned by this task, and
    /// alive for the task's lifetime.
    pub unsafe fn init(&self, base: usize, size: usize) -> bool {
        // SAFETY: single-threaded userspace; the global is
        // only touched through this allocator.
        unsafe { (*self.inner.get()).init(base, size) }
    }

    /// Bytes still free (a diagnostic for `initctl status`
    /// one day; today it is the heap-health check in tests).
    pub fn free_bytes(&self) -> usize {
        // SAFETY: as above.
        unsafe { (*self.inner.get()).free }
    }

    fn alloc_inner(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as above.
        unsafe { (*self.inner.get()).alloc_inner(layout) }
    }

    fn dealloc_inner(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as above.
        unsafe { (*self.inner.get()).dealloc_inner(ptr, layout) }
    }
}

impl HeapInner {
    /// Install the region. Returns `false` when already
    /// installed or the region is too small for one block.
    ///
    /// # Safety
    ///
    /// The region must be writable, owned by this task, and
    /// alive for the task's lifetime.
    pub unsafe fn init(&mut self, base: usize, size: usize) -> bool {
        if self.head.is_null() && base != 0 && size >= 64 {
            // Align the base up to 16 and the end down to 16.
            let start = base.next_multiple_of(16);
            let end = (base + size) & !15;
            if end <= start + 16 {
                return false;
            }
            let block = start as *mut FreeBlock;
            // SAFETY: the region is ours and big enough.
            unsafe {
                (*block).size = end - start;
                (*block).next = null_mut();
            }
            self.head = block;
            self.base = start;
            self.size = end - start;
            self.free = end - start;
            true
        } else {
            false
        }
    }

    fn alloc_inner(&mut self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let need = (layout.size() + 15) & !15;
        // The block must hold the header (16 bytes) plus the
        // payload, and the payload starts 16 bytes into the
        // block — so an aligned payload needs the block itself
        // aligned to `align` (16-byte header, `align` a power
        // of two >= 16).
        let total = need + 16;
        let mut prev: *mut FreeBlock = null_mut();
        let mut cur = self.head;
        while !cur.is_null() {
            // SAFETY: `cur` is a live list node.
            let (size, next) = unsafe { ((*cur).size, (*cur).next) };
            let block_addr = cur as usize;
            if size >= total && block_addr.is_multiple_of(align) {
                // The header records the size actually taken,
                // so `dealloc` frees exactly what `alloc`
                // took — including the tail of a block taken
                // whole (no leak when the remainder is < 32).
                let taken;
                if size - total >= 32 {
                    // Split: the tail stays free.
                    let tail = (block_addr + total) as *mut FreeBlock;
                    unsafe {
                        (*tail).size = size - total;
                        (*tail).next = next;
                        (*cur).size = total;
                    }
                    taken = total;
                    if prev.is_null() {
                        self.head = tail;
                    } else {
                        unsafe { (*prev).next = tail };
                    }
                } else {
                    // Take the whole block.
                    unsafe {
                        (*cur).size = size;
                    }
                    taken = size;
                    if prev.is_null() {
                        self.head = next;
                    } else {
                        unsafe { (*prev).next = next };
                    }
                }
                self.free -= taken;
                return (block_addr + 16) as *mut u8;
            }
            prev = cur;
            cur = next;
        }
        null_mut()
    }

    fn dealloc_inner(&mut self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let block_addr = (ptr as usize) - 16;
        let block = block_addr as *mut FreeBlock;
        // SAFETY: the pointer came from this allocator; the
        // header holds the size `alloc` recorded.
        let size = unsafe { (*block).size };
        unsafe {
            (*block).next = self.head;
        }
        self.head = block;
        self.free += size;
        self.coalesce();
    }

    /// Merge adjacent free blocks (sorted by address first).
    fn coalesce(&mut self) {
        // Sort the list by address (insertion sort — the list
        // is short: at most a few dozen blocks in 64 KiB).
        let mut sorted: *mut FreeBlock = null_mut();
        let mut cur = self.head;
        while !cur.is_null() {
            let next = unsafe { (*cur).next };
            if sorted.is_null() || (cur as usize) < (sorted as usize) {
                unsafe { (*cur).next = sorted };
                sorted = cur;
            } else {
                let mut p = sorted;
                while !unsafe { (*p).next }.is_null()
                    && (unsafe { (*p).next } as usize) < (cur as usize)
                {
                    p = unsafe { (*p).next };
                }
                unsafe {
                    (*cur).next = (*p).next;
                    (*p).next = cur;
                }
            }
            cur = next;
        }
        // Merge neighbours.
        let mut p = sorted;
        while !p.is_null() {
            let next = unsafe { (*p).next };
            if !next.is_null() && (p as usize) + unsafe { (*p).size } == (next as usize) {
                unsafe {
                    (*p).size += (*next).size;
                    (*p).next = (*next).next;
                }
            } else {
                p = next;
            }
        }
        self.head = sorted;
    }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.alloc_inner(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.dealloc_inner(ptr, layout)
    }
}

/// The global allocator. Installed by [`start`] from the
/// kernel-handed `StartInfo`. RISC-V only: on the host the
/// test binary uses std's allocator — an uninitialised `Heap`
/// here would make every allocation in every dependent's host
/// tests fail (the old tree's Batch 9 bug, one allocator too
/// many, same shape).
#[cfg(target_arch = "riscv64")]
#[global_allocator]
pub static ALLOCATOR: Heap = Heap::new();

/// Bytes still free in the heap (0 before `start` installs
/// it; 0 on the host, where this allocator does not exist).
pub fn heap_free_bytes() -> usize {
    #[cfg(target_arch = "riscv64")]
    {
        ALLOCATOR.free_bytes()
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

// ---------------------------------------------------------------------
// The entry point.
// ---------------------------------------------------------------------

/// The region the kernel hands a program at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartInfo {
    pub heap_base: *mut u8,
    pub heap_size: usize,
}

impl StartInfo {
    pub const fn new(heap_base: *mut u8, heap_size: usize) -> Self {
        Self {
            heap_base,
            heap_size,
        }
    }
}

/// Install the heap from `info`. Returns `true` when this
/// call installed it. On the host this is a no-op (there is no
/// global `Heap` there — see `ALLOCATOR`).
///
/// # Safety
///
/// The region must be writable, owned by this task, and alive
/// for the task's lifetime (the kernel-handed region is).
pub unsafe fn init_runtime(info: StartInfo) -> bool {
    #[cfg(target_arch = "riscv64")]
    {
        // SAFETY: the region satisfies `Heap::init`'s contract
        // (the kernel handed it to us).
        unsafe { ALLOCATOR.init(info.heap_base as usize, info.heap_size) }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = info;
        false
    }
}

/// Run a program: install the heap, call `main`, exit with
/// its return code. Never returns.
pub fn start(info: StartInfo, main: fn() -> i32) -> ! {
    unsafe {
        init_runtime(info);
    }
    let code = main();
    exit(code)
}

/// Generate a program's `_start`: read `StartInfo` from the
/// initial stack (`[sp]` = heap base, `[sp+8]` = heap size),
/// then `tail` into [`start`] with the program's `main`.
///
/// RISC-V only, like the kernel's `_start`: on the host the
/// macro expands to nothing and the bin is an empty shell —
/// the library carries all testable code.
///
/// Usage (in the program's bin crate):
/// ```ignore
/// rustv_rt::entry!(main);
/// ```
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[cfg(target_arch = "riscv64")]
        #[no_mangle]
        #[unsafe(naked)]
        pub unsafe extern "C" fn _start() -> ! {
            core::arch::naked_asm!(
                "ld a0, 0(sp)",
                "ld a1, 8(sp)",
                "la a2, {main}",
                "tail {start}",
                main = sym $main,
                start = sym $crate::start,
            )
        }
    };
}

/// The panic handler: exit with code 1. It cannot live in
/// this library: a dependency is built without `cfg(test)`,
/// so a handler here would conflict with std's handler in
/// every dependent crate's host test build (duplicate lang
/// item). Each program's BIN defines it instead (like the
/// kernel's `main.rs`), by invoking this macro:
///
/// ```ignore
/// rustv_rt::panic_handler!();
/// ```
#[macro_export]
macro_rules! panic_handler {
    () => {
        #[cfg(not(test))]
        #[panic_handler]
        fn panic(_info: &core::panic::PanicInfo) -> ! {
            $crate::exit(1)
        }
    };
}

// Alloc failure: there is no custom `#[alloc_error_handler]`
// on stable Rust (it is still an unstable feature), so an
// out-of-memory goes through the default handler, which
// panics — and the panic handler above exits with code 1.
// That is the behaviour this crate wants (a program that
// exhausts its 64 KiB heap is a bug, and it dies visibly),
// just reached through the panic path instead of a direct
// exit.
// ---------------------------------------------------------------------
// Raw syscalls.
// ---------------------------------------------------------------------

/// The raw trap: `a7` = number, `a0`–`a4` = args, `a0` =
/// return. On riscv64 this is a real `ecall`; on the host it
/// returns `-ENOSYS` so the wrappers stay testable.
#[cfg(target_arch = "riscv64")]
unsafe fn ecall(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    // SAFETY: the ecall traps to the kernel, which saves and
    // restores every register; the asm touches no stack.
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0 => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a7") nr,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(target_arch = "riscv64"))]
unsafe fn ecall(_nr: u64, _a0: u64, _a1: u64, _a2: u64, _a3: u64, _a4: u64) -> i64 {
    -38 // -ENOSYS on the host: the wrappers stay testable.
}

fn sys0(nr: u64) -> i64 {
    // SAFETY: the args are all zero; the number is a valid
    // syscall number.
    unsafe { ecall(nr, 0, 0, 0, 0, 0) }
}

fn sys1(nr: u64, a0: u64) -> i64 {
    // SAFETY: as above.
    unsafe { ecall(nr, a0, 0, 0, 0, 0) }
}

fn sys2(nr: u64, a0: u64, a1: u64) -> i64 {
    // SAFETY: as above.
    unsafe { ecall(nr, a0, a1, 0, 0, 0) }
}

fn sys3(nr: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    // SAFETY: as above.
    unsafe { ecall(nr, a0, a1, a2, 0, 0) }
}

fn sys5(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    // SAFETY: as above.
    unsafe { ecall(nr, a0, a1, a2, a3, a4) }
}

/// `exit(code)` — never returns.
pub fn exit(code: i32) -> ! {
    sys1(proto::SYS_EXIT, code as u64);
    // The kernel never returns from exit; if it somehow does,
    // park forever (there is nothing sane to return to).
    loop {
        core::hint::spin_loop();
    }
}

/// `write(fd, buf, len)` — the byte count written, or a
/// negative errno.
pub fn write(fd: i32, buf: &[u8]) -> i64 {
    sys3(
        proto::SYS_WRITE,
        fd as u64,
        buf.as_ptr() as u64,
        buf.len() as u64,
    )
}

/// Write `s` to stdout (fd 1). The kernel's `write` ignores
/// the fd for userspace (all output goes to the serial
/// console), so fd 1 is the convention.
pub fn print(s: &str) {
    let _ = write(1, s.as_bytes());
}

/// `read(fd, buf)` — the byte count read, 0 at EOF, or a
/// negative errno. Fd 0 is the UART stdin queue:
/// non-blocking, `-EAGAIN` when empty (the shell polls and
/// yields; there is no blocking-read syscall). Fds 3 and up
/// stream an open file or directory, at most
/// `proto::FS_IO_MAX` bytes per call; a directory read
/// returns one `"name\n"` / `"name/\n"` entry per call.
pub fn read(fd: i32, buf: &mut [u8]) -> i64 {
    sys3(
        proto::SYS_READ,
        fd as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// `open(path, flags)` — the new fd (3 and up), or a
/// negative errno. Flags are the `proto::O_*` constants. The
/// wrapper owns the NUL termination (the kernel reads the
/// path until NUL, at most 255 bytes); a longer path is
/// `-E2BIG` here rather than silently truncated to a
/// different file, and an interior NUL is `-EINVAL`.
pub fn open(path: &str, flags: u32) -> i64 {
    if path.len() > 255 {
        return -proto::E2BIG;
    }
    if path.as_bytes().contains(&0) {
        return -proto::EINVAL;
    }
    let mut buf = [0u8; 256];
    buf[..path.len()].copy_from_slice(path.as_bytes());
    buf[path.len()] = 0;
    sys2(proto::SYS_OPEN, buf.as_ptr() as u64, flags as u64)
}

/// `close(fd)` — 0, or `-EBADF` for an unopened fd (fds
/// 0/1/2 are never in the table, so closing one is `-EBADF`
/// too).
pub fn close(fd: i32) -> i64 {
    sys1(proto::SYS_CLOSE, fd as u64)
}

/// `surface_submit(id, packed_geom, pixels)` — hand the
/// kernel a solid surface for the compositor. `id` 0
/// allocates (the new id is returned); a nonzero id updates
/// the caller's own surface. `packed_geom` comes from
/// `proto::pack_surface_geom`; `pixels` is B8G8R8X8,
/// `w * h * 4` bytes, w/h at most 256. No GPU handle is
/// needed to submit (only takeover/blit are gated), and
/// without a compositor the surface still lands in the
/// kernel's 8-slot table — a full table is `-ENOSPC`, an
/// oversize geometry `-EFBIG`.
pub fn surface_submit(id: u32, packed_geom: u64, pixels: &[u8]) -> i64 {
    sys3(
        proto::SYS_SURFACE_SUBMIT,
        id as u64,
        packed_geom,
        pixels.as_ptr() as u64,
    )
}

/// `yield()` — give up the rest of the quantum.
pub fn yield_now() {
    let _ = sys0(proto::SYS_YIELD);
}

/// `sleep_until(deadline_ms)` — block until the uptime-ms
/// deadline (the `uptime()` clock); a past deadline returns
/// at once. May return EARLY when a message lands in the
/// mailbox (or the task is being terminated): loop and
/// re-check, like init's supervisor loop. 0, or a negative
/// errno (host stub: `-ENOSYS`, so host code must not rely
/// on actually sleeping).
pub fn sleep_until(deadline_ms: u64) -> i64 {
    sys1(proto::SYS_SLEEP_UNTIL, deadline_ms)
}

/// One timer tick in ms: the kernel's wake precision for
/// `sleep_until`/`input_wait` deadlines. Poll loops sleep
/// one tick between tries — the shortest block that is
/// still a block, not a yield-spin.
pub const TICK_MS: u64 = 10;

/// The uptime-ms deadline `ms` after `now_ms`. Saturating:
/// a deadline at `u64::MAX` simply never expires on its own
/// (a message or termination still wakes the sleeper).
pub fn sleep_deadline(now_ms: u64, ms: u64) -> u64 {
    now_ms.saturating_add(ms)
}

/// Block for about `ms` (one tick of precision), waking
/// early if a message lands — callers loop and re-check,
/// the `sleep_until` shape. On a kernel without
/// `sleep_until` (or the host stub) the errno degrades to
/// the old yield, never a spin, so poll/retry loops can
/// call this unconditionally.
pub fn sleep_ms(ms: u64) {
    if sleep_until(sleep_deadline(uptime(), ms)) < 0 {
        yield_now();
    }
}

/// `getpid()` — this task's pid.
pub fn getpid() -> u32 {
    sys0(proto::SYS_GETPID) as u32
}

/// `uptime()` — milliseconds since boot. A failed read
/// (which cannot happen on target — the kernel always answers
/// — but does on the host, where there is no kernel) reads as
/// 0 rather than a negative errno cast to a huge `u64`, so
/// backoff arithmetic (`now + BACKOFF`) cannot overflow.
pub fn uptime() -> u64 {
    let r = sys0(proto::SYS_UPTIME);
    if r < 0 {
        0
    } else {
        r as u64
    }
}

/// `spawn(path)` — start a program by spawn-table name.
/// The new pid, or a negative errno. The wrapper owns the
/// NUL termination: the kernel reads the name until NUL (at
/// most 255 bytes), so a bare `&str` would read past its end.
pub fn spawn(path: &str) -> i64 {
    let mut buf = [0u8; 256];
    let n = path.len().min(255);
    buf[..n].copy_from_slice(&path.as_bytes()[..n]);
    buf[n] = 0;
    sys1(proto::SYS_SPAWN, buf.as_ptr() as u64)
}

/// `spawn_caps(path, caps)` — like `spawn`, plus initial
/// capability bits for the child (M6, R3).
pub fn spawn_caps(path: &str, caps: u32) -> i64 {
    let mut buf = [0u8; 256];
    let n = path.len().min(255);
    buf[..n].copy_from_slice(&path.as_bytes()[..n]);
    buf[n] = 0;
    sys2(proto::SYS_SPAWN_CAPS, buf.as_ptr() as u64, caps as u64)
}

/// `msg_send(dst, buf)` — the bytes queued, or a negative
/// errno (`-EAGAIN` when the mailbox is full, `-ESRCH` for an
/// unknown pid).
pub fn msg_send(dst: u32, buf: &[u8]) -> i64 {
    sys3(
        proto::SYS_MSG_SEND,
        dst as u64,
        buf.as_ptr() as u64,
        buf.len() as u64,
    )
}

/// `msg_recv(buf)` — block until a message arrives, copy the
/// payload into `buf`, return its length (or a negative
/// errno). The raw path: the envelope is stripped.
pub fn msg_recv(buf: &mut [u8]) -> i64 {
    sys2(
        proto::SYS_MSG_RECV,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// `msg_try_recv(buf)` — like `msg_recv` but `-EAGAIN` when
/// the mailbox is empty instead of blocking.
pub fn msg_try_recv(buf: &mut [u8]) -> i64 {
    sys2(
        proto::SYS_MSG_TRY_RECV,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// `msg_recv_stamped(buf)` — like `msg_recv`, but the buffer
/// receives the 9-byte `MailboxMsg` envelope plus the payload
/// (`9 + len` bytes in all). The sender pid and caps in the
/// envelope are kernel-stamped (R4).
pub fn msg_recv_stamped(buf: &mut [u8]) -> i64 {
    sys2(
        proto::SYS_MSG_RECV_STAMPED,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// `msg_try_recv_stamped(buf)` — non-blocking stamped recv.
pub fn msg_try_recv_stamped(buf: &mut [u8]) -> i64 {
    sys2(
        proto::SYS_MSG_TRY_RECV_STAMPED,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// `register_name(name)` — register an alias for this task's
/// pid (M6, R2). 0, or a negative errno.
pub fn register_name(name: &str) -> i64 {
    sys2(
        proto::SYS_REGISTER_NAME,
        name.as_ptr() as u64,
        name.len() as u64,
    )
}

/// `lookup_name(name)` — resolve a name to a pid (M6, R2).
/// The pid, or `-ESRCH`.
pub fn lookup_name(name: &str) -> i64 {
    sys2(
        proto::SYS_LOOKUP_NAME,
        name.as_ptr() as u64,
        name.len() as u64,
    )
}

/// `handle_grant(target_pid, name, object, rights)` — grant a
/// derived handle (M6, R3). `target_pid == 0` means a pending
/// grant by `name` (attached at every future spawn of that
/// name); otherwise the handle goes into the live task's
/// table. 0, or a negative errno (`-EPERM` without `GRANT` on
/// the object).
pub fn handle_grant(target_pid: u32, name: &str, object: u8, rights: u8) -> i64 {
    sys5(
        proto::SYS_HANDLE_GRANT,
        target_pid as u64,
        name.as_ptr() as u64,
        name.len() as u64,
        object as u64,
        rights as u64,
    )
}

/// `session_switch()` — bump the session generation (M6, R3).
/// Returns the new generation, or `-EPERM`.
pub fn session_switch() -> i64 {
    sys0(proto::SYS_SESSION_SWITCH)
}

/// `terminate(pid)` — mark another task dying (M6). The
/// victim's own hart terminates it at its next scheduling
/// point; init learns of it through `exit <pid> 137`. Only
/// PID 1 and `InitControl` holders may call it. 0, or a
/// negative errno.
pub fn terminate(pid: u32) -> i64 {
    sys1(proto::SYS_TERMINATE, pid as u64)
}

/// `net_status(buf)` — fill a 28-byte `NetStatus` (M8). 0, or
/// a negative errno (`-ENODEV` with no net device).
pub fn net_status(buf: &mut [u8; 28]) -> i64 {
    sys1(proto::SYS_NET_STATUS, buf.as_mut_ptr() as u64)
}

/// `net_ping(ip, timeout_ms)` — start an ICMP echo to `ip`
/// (big-endian byte order, as in `NetStatus`). 0 when under
/// way, a negative errno otherwise (no device, no lease,
/// busy, off-link with no gateway).
pub fn net_ping(ip: u32, timeout_ms: u32) -> i64 {
    sys2(proto::SYS_NET_PING, ip as u64, timeout_ms as u64)
}

/// `net_ping_poll()` — the ping in flight (M8). `-EAGAIN`
/// while it runs, the round-trip in ms when the reply
/// arrived, a negative errno when it failed, `-EINVAL` when
/// no ping has ever started.
pub fn net_ping_poll() -> i64 {
    sys0(proto::SYS_NET_PING_POLL)
}

/// `net_dns(name, timeout_ms)` — start a DNS A-record query
/// for `name` to the lease's DNS server (2026-12-27). 0
/// when under way, a negative errno otherwise (no device,
/// no lease, no DNS server in the lease, busy, bad name).
pub fn net_dns(name: &str, timeout_ms: u32) -> i64 {
    sys3(
        proto::SYS_NET_DNS,
        name.as_ptr() as u64,
        name.len() as u64,
        timeout_ms as u64,
    )
}

/// `net_dns_poll()` — the DNS query in flight (2026-12-27).
/// `-EAGAIN` while it runs, the resolved address (big-endian
/// byte order, as in `NetStatus`) when the reply arrived, a
/// negative errno when it failed (`-ENOENT` for NXDOMAIN /
/// no A record), `-EINVAL` when no query has ever started.
pub fn net_dns_poll() -> i64 {
    sys0(proto::SYS_NET_DNS_POLL)
}

/// `input_wait(deadline_ms, wake_on_stdin)` — block until
/// an input event deliverable to this task is queued
/// (returns 1; the event stays queued for `input_poll`), or
/// the uptime-ms deadline passes / a message lands / stdin
/// bytes pend (`wake_on_stdin`, the shell) / termination
/// (returns 0). Loop and re-check, the `sleep_until` shape;
/// pass a bounded deadline (next periodic work or a
/// heartbeat). Needs a live INPUT READ handle (`-EPERM`);
/// on a kernel without the syscall (or the host stub)
/// `-ENOSYS`, so callers fall back to `yield_now`.
pub fn input_wait(deadline_ms: u64, wake_on_stdin: bool) -> i64 {
    sys2(
        proto::SYS_INPUT_WAIT,
        deadline_ms,
        if wake_on_stdin {
            proto::INPUT_WAIT_STDIN
        } else {
            0
        },
    )
}

/// `input_poll(buf)` — one input event into `buf`, 1 when
/// delivered, `-EAGAIN` when the queue is empty. Needs a live
/// INPUT READ handle (M6, R3).
pub fn input_poll(buf: &mut [u8]) -> i64 {
    sys2(
        proto::SYS_INPUT_POLL,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// `fb_takeover()` — register this task as the compositor. 0,
/// or a negative errno. Needs a live GPU READ|WRITE handle
/// (M6, R3).
pub fn fb_takeover() -> i64 {
    sys0(proto::SYS_FB_TAKEOVER)
}

/// `focus_set(pid)` — set the keyboard-focus pid (0 clears
/// it). Needs a live INPUT READ handle (M6, R3).
pub fn focus_set(pid: u32) -> i64 {
    sys1(proto::SYS_FOCUS_SET, pid as u64)
}

/// `fb_blit(pixels, packed_rect)` — copy a B8G8R8X8 rect
/// (caller stride == w, `packed_rect` from
/// `proto::pack_blit_rect`) into the display at (x, y).
/// Compositor-only (`-EPERM` for anyone else), `-ENOSYS`
/// with no display, `-EINVAL` for a short buffer or an
/// off-screen/oversize rect.
pub fn fb_blit(pixels: &[u8], packed_rect: u64) -> i64 {
    sys3(
        proto::SYS_FB_BLIT,
        pixels.as_ptr() as u64,
        pixels.len() as u64,
        packed_rect,
    )
}

/// `surface_destroy(id)` — free the caller's own surface.
/// `-EPERM` for another task's, `-ESRCH` for an unknown id.
pub fn surface_destroy(id: u32) -> i64 {
    sys1(proto::SYS_SURFACE_DESTROY, id as u64)
}

/// `surface_read(id, buf)` — header (32 B, see
/// `proto::parse_surface_header`) plus pixels into `buf`;
/// returns total bytes. An empty `buf` probes: it returns
/// the total needed and copies nothing — but pass a real
/// buffer's `&mut buf[..0]`, not `&mut []`: a dangling
/// empty-slice pointer fails the kernel's buffer check
/// (`-EFAULT`) before the probe is seen. Compositor-only
/// (`-EPERM`), `-ESRCH` unknown id, `-EINVAL` short buffer.
pub fn surface_read(id: u32, buf: &mut [u8]) -> i64 {
    sys3(
        proto::SYS_SURFACE_READ,
        id as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

/// `task_list(buf)` — fill `buf` with 24 B entries (pid
/// u64 plus name[16], see `proto::parse_task_entry`); returns
/// the entry count, not the byte count. A buffer holding no
/// whole entry returns 0.
pub fn task_list(buf: &mut [u8]) -> i64 {
    sys2(
        proto::SYS_TASK_LIST,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heap_in_a_vec() -> (Heap, alloc::vec::Vec<u8>) {
        let mut backing = alloc::vec![0u8; 4096];
        let base = backing.as_mut_ptr() as usize;
        let h = Heap::new();
        assert!(unsafe { h.init(base, 4096) });
        (h, backing)
    }

    #[test]
    fn heap_alloc_free_round_trips() {
        let (h, _backing) = heap_in_a_vec();
        let free0 = h.free_bytes();
        let p = h.alloc_inner(Layout::from_size_align(64, 8).unwrap());
        assert!(!p.is_null());
        assert!(h.free_bytes() < free0);
        h.dealloc_inner(p, Layout::from_size_align(64, 8).unwrap());
        assert_eq!(h.free_bytes(), free0, "free returns the bytes");
    }

    #[test]
    fn heap_alloc_returns_null_when_full() {
        let (h, _backing) = heap_in_a_vec();
        let p = h.alloc_inner(Layout::from_size_align(8192, 8).unwrap());
        assert!(p.is_null(), "a 4 KiB heap cannot hold 8 KiB");
    }

    #[test]
    fn heap_splits_and_coalesces() {
        let (h, _backing) = heap_in_a_vec();
        let a = h.alloc_inner(Layout::from_size_align(64, 8).unwrap());
        let b = h.alloc_inner(Layout::from_size_align(64, 8).unwrap());
        let c = h.alloc_inner(Layout::from_size_align(64, 8).unwrap());
        assert!(!a.is_null() && !b.is_null() && !c.is_null());
        let free3 = h.free_bytes();
        h.dealloc_inner(b, Layout::from_size_align(64, 8).unwrap());
        h.dealloc_inner(a, Layout::from_size_align(64, 8).unwrap());
        // a and b are adjacent: coalescing gives one block.
        let big = h.alloc_inner(Layout::from_size_align(128, 8).unwrap());
        assert!(!big.is_null(), "coalesced neighbours hold 128 bytes");
        let _ = free3;
        let _ = c;
    }

    #[test]
    fn host_ecall_returns_enosys() {
        // On the host there is no kernel: every wrapper
        // returns -ENOSYS instead of trapping.
        assert_eq!(sys0(proto::SYS_GETPID), -38);
        assert_eq!(sys0(proto::SYS_UPTIME), -38);
        assert_eq!(sleep_until(60_000), -proto::ENOSYS);
        assert_eq!(input_wait(60_000, true), -proto::ENOSYS);
    }

    #[test]
    fn sleep_deadline_adds_and_saturates() {
        assert_eq!(sleep_deadline(0, TICK_MS), 10);
        assert_eq!(sleep_deadline(5_000, TICK_MS), 5_010);
        assert_eq!(sleep_deadline(u64::MAX, TICK_MS), u64::MAX);
        assert_eq!(sleep_deadline(u64::MAX - 5, TICK_MS), u64::MAX);
        // Host: sleep_ms degrades to a yield (also -ENOSYS,
        // ignored) instead of trapping or spinning.
        sleep_ms(TICK_MS);
    }

    #[test]
    fn fs_and_surface_wrappers_are_enosys_on_the_host() {
        // The sh wrappers ride the same host stub: no kernel,
        // no trap, just -ENOSYS (the two argument checks in
        // `open` run before the syscall, so they answer even
        // here).
        let mut buf = [0u8; 16];
        assert_eq!(read(0, &mut buf), -proto::ENOSYS);
        assert_eq!(open("/hello.txt", proto::O_RDONLY), -proto::ENOSYS);
        assert_eq!(close(3), -proto::ENOSYS);
        assert_eq!(
            surface_submit(0, proto::pack_surface_geom(0, 0, 1, 1, 0), &[0; 4]),
            -proto::ENOSYS
        );
        let long = alloc::string::String::from_utf8(alloc::vec![b'a'; 256]).unwrap();
        assert_eq!(open(&long, proto::O_RDONLY), -proto::E2BIG);
        assert_eq!(open("/a\0b", proto::O_RDONLY), -proto::EINVAL);
    }

    #[test]
    fn display_wrappers_are_enosys_on_the_host() {
        let mut buf = [0u8; 64];
        assert_eq!(
            fb_blit(&[0; 4], proto::pack_blit_rect(0, 0, 1, 1)),
            -proto::ENOSYS
        );
        assert_eq!(surface_destroy(1), -proto::ENOSYS);
        assert_eq!(surface_read(1, &mut buf), -proto::ENOSYS);
        assert_eq!(surface_read(1, &mut []), -proto::ENOSYS);
        assert_eq!(task_list(&mut buf), -proto::ENOSYS);
    }
}
