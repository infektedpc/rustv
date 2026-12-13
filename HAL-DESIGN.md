# RustV HAL split — design

Framekernel/OSTD-style split, chosen by Erin with Joel present
(2026-12-09). All `unsafe` in the kernel moves into ONE small new
crate, `rustv-hal` (`hal/`, no_std, core-only, zero external
dependencies), exposing only safe APIs. The kernel crate then
carries `#![forbid(unsafe_code)]` (lib + bin), so the compiler
enforces that no new unsafe creeps back into the kernel. The
HAL crate denies `unsafe_op_in_unsafe_fn`,
`clippy::undocumented_unsafe_blocks`, and
`clippy::missing_safety_doc`.

## Trust boundary (read this before judging a HAL API)

The kernel cannot call any `unsafe fn` — `forbid(unsafe_code)`
forbids the `unsafe` block the call would need. So every HAL
API the kernel calls is a *safe* fn. A safe fn must be sound
for all inputs, and some hardware operations cannot be made
unconditionally sound (switching stacks, writing a CSR with an
address, reading a device register). For those, HAL's API is a
**trust boundary**: the fn is safe, and its soundness rests on
a documented caller contract that the kernel upholds by
construction (the same class of argument the old `# Safety`
docs on `switch()` / `riscv_trap_handler` made — moved into
HAL's API contract, not dropped). Every such contract is
listed in `HAL-SAFETY.md` with the exact kernel code that
upholds it. Where a sound typed API is cheap, HAL uses it
instead (e.g. `PhysMmio` keeps its `unsafe fn new`, and adds
a safe `open(base)` constructor whose contract is that the
base is a DTB-discovered virtio-mmio slot base — the kernel
only ever passes DTB bases, so the constructor is sound by
construction; `Context` can only come from HAL stack
fabrication or `Context::zero()` for the idle context —
`Context::new(sp)` goes away).

Out of scope: `userspace/rt`'s 42 unsafe sites (raw ecall
syscall wrappers — the userspace/kernel boundary, not hardware
access). Left as-is.

## HAL module layout

- `csr` — CSR read/write/set/clear: `time`, `sip`, `sie`,
  `sstatus`, `stvec`, `sscratch`; `read_time`. Host: CSR reads
  return 0, writes are no-ops (same as today).
- `sbi` — wholesale move of kernel `sbi.rs` (ecall asm inside;
  already a safe API; host returns NOT_SUPPORTED).
- `mmio` — volatile `read/write_u8/u16/u32/u64(addr)`,
  `fence()` (memory barrier), `leak_zeroed<T>() -> &'static mut T`
  (fresh heap memory for device queue blocks — replaces
  `Box::leak(Box::new_zeroed().assume_init())` in the drivers),
  `copy_nonoverlapping(src_addr, dst_addr, len)` (phase 5:
  the byte copy the driver test sims need between a backing
  store and a guest buffer).
- `heap` — wholesale move of kernel `heap.rs`: `Heap`,
  `SpinLock`/`SpinLockGuard`, `LockedHeap` + `GlobalAlloc` impl,
  `HEAP_ALIGN`, `MIN_BLOCK_SIZE`, `total_bytes`/`free_bytes`.
  The `#[global_allocator]` static itself stays in the kernel
  (it contains no unsafe; the `GlobalAlloc` impl is the unsafe
  part and lives here). `smoke_test` becomes stats-only in HAL;
  the kernel prints the line.
- `vm` — wholesale move of kernel `vm.rs`: page-table statics,
  `map_1g/2m/4k`, `map_user_page[_in]`, `protect_user_page[_in]`,
  `init` (satp asm), `flush_tlb`, `root_ppn`, index/PTE math,
  constants.
- `trap` — `TrapFrame` + layout asserts, trap-entry
  `global_asm` (`riscv_trap_entry`, `user_entry_stub`),
  `riscv_trap_handler` **trampoline** (safe `extern "C"` fn:
  converts the frame pointer — justified by the entry asm —
  and calls the registered kernel handler), `register_handler`,
  `init_stvec`, `enable_interrupts`, `enable_timer_ipi`,
  `enable_sum`, `halt`, `wait_for_interrupt` (one `wfi` that
  returns — the park loop's primitive; unlike `halt()` it
  does NOT mask SIE, so the timer tick can wake the hart),
  `SIE_MASK`, `USER_ENTRY_SSTATUS`,
  `SSTATUS_SPP`, `user_entry_stub_addr()`. Also `HartCb` +
  `HART_CB` + `init_hart`/`set_hart_cb`/`set_sscratch`/
  `hart_cb_addr` (the trap entry's data dependency lives with
  the entry asm).
- `context` — `Context` + `switch`/`enter` naked fns (riscv64)
  + raw-pointer signatures `switch(from: *mut Context, to:
  *const Context)`, `enter(to: *const Context) -> !` (safe
  fns; see "Raw-pointer switch contract" below). `Context`
  has no public arbitrary-`sp` constructor (see `task`).
- `task` — kernel-stack fabrication: `KernelStack` holds the
  16 KiB `Box`, `kstack_top`, `ctx: Context`, and the trap
  frame; `fabricate_user_stack(entry, user_sp, stub_addr)`.
  Replaces `Task::new_for_user`'s raw-pointer frame/switch
  fabrication. The kernel's `Task` holds a `KernelStack`
  instead of `kstack`/`ctx`/`trap_frame` raw pointers.
- `uart` — `Uart` + `UART0` + `write_fmt`/`write_fmt_unlocked`
  + print lock (moved from kernel `uart.rs`); `drain_rx` takes
  a push callback (it calls back into kernel `input` today).
  The kernel's `print!`/`println!` macros call HAL.
- `plic` — address math + `init`/`claim`/`complete` (volatile
  inside). `on_external` dispatch stays in the kernel (it calls
  HAL `claim`/`complete` + uart drain + devices).
- `virtio` — `Mmio` trait, `PhysMmio` (`unsafe fn new` kept,
  plus the safe trust-boundary `open(base)` constructor — the
  kernel only ever passes DTB-discovered slot bases),
  `VirtioMmio` + transport fns (`probe`, `negotiate`, `status`,
  `reg`, constants, `legacy_used_offset`, `memory_barrier`,
  slot helpers) + the sim test double. Drivers stay in the
  kernel and use `hal::virtio::*` + `hal::mmio` helpers.
- `dtb` — safe `virtio_mmio_bases(dtb_addr: usize, out: &mut
  [u64; MAX_VIRTIO_NODES]) -> usize`: validates the FDT header
  (magic + totalsize) inside HAL, then parses over a slice.
  The old `pub unsafe fn` disappears.
- `user` — user-memory access for the syscall dispatcher and
  the ELF loader: `copy_to_user(dst_addr, src)`,
  `copy_from_user(dst, src_addr)`, `read/write_user_byte`,
  `write_user_u16/u32` (little-endian, byte-wise, so no
  alignment requirement), `write_bytes_to_user`,
  `user_slice(addr, len)` / `user_slice_mut(addr, len)` (for
  the `read`/`write`/blit/surface paths, which hand the
  caller's buffer straight to the fs/surface layer; a zero
  length returns an empty slice without touching `addr`;
  both return `&'static` borrows — the trust-boundary shape,
  as with `StaticCell::get_mut`, used synchronously inside
  one syscall).
  Callers must have validated the range (`Task::buffer_ok` /
  ELF parser) and run with SIE off on the owning hart —
  documented in `HAL-SAFETY.md` and in `hal/src/user.rs`.
  `is_user_va` stays in `hal::vm` and is deliberately NOT
  re-checked by these fns: `buffer_ok` is strictly stronger
  (every region lives inside the carve-out, so a `buffer_ok`
  pass implies `is_user_va`), and the loader's destinations
  are pages it just mapped — the re-check would be dead code
  on every real path.

## Kernel side

- `kernel/Cargo.toml` gains `rustv-hal = { path = "../hal" }`.
- Moved modules are deleted from the kernel; callers update
  imports (`crate::heap::SpinLock` → `rustv_hal::heap::SpinLock`,
  etc.). Thin re-export shims are NOT used — the end state
  should show the split honestly.
- `lib.rs` gains `#![forbid(unsafe_code)]` (phase 7) and
  `main.rs` (bin) the same. `global_asm!` in `main.rs` (`_start`)
  is not `unsafe` code per the lint, so it stays.
- `trap.rs` keeps dispatch only: `handle_trap(frame: &mut
  TrapFrame, hart)` (safe), `on_ipi`, `handle_fault`; it
  registers itself with HAL before `init_stvec`.
- `tasks.rs` keeps the scheduler, directory, balance policy;
  `SCHEDULERS`/`HART_CB` `static mut` access moves to HAL
  (`scheduler()` reads a HAL-owned `StaticCell` — see
  "`StaticCell`: the per-hart static primitive" below; the
  `Scheduler` type itself stays in the kernel because it
  contains kernel types).

## `StaticCell`: the per-hart static primitive (phase 4)

`hal::cell::StaticCell<T>` wraps `UnsafeCell<T>` and exposes
one safe accessor, `get_mut(&'static self) -> &'static mut
T`, whose soundness rests on a documented caller contract:
call only with SIE off, only from the owning hart, never
while another `&mut` to the same cell is live. The kernel
upholds it by construction (trap context runs with SIE off,
tasks never migrate). This replaces the scattered `static
mut` + `unsafe` blocks (`SCHEDULERS`, `HART_CB`, ...) with
one audited primitive. `HART_CB` is HAL-owned behind one;
the kernel's `SCHEDULERS` is `[StaticCell<Scheduler>;
MAX_HARTS]` — only the cell moved, not the `Scheduler` type
(it contains `Task`, `QueuedMsg`, handles, fs state).

## Raw-pointer switch contract (phase 4)

`hal::context::switch` / `enter` are safe fns taking raw
pointers, not references. A reference-based wrapper was
considered and rejected: the scheduler takes the raw `from`
pointer *before* `decide()` borrows the scheduler mutably,
so a `&mut Context` would not survive that borrow pattern
without restructuring the yield path (rule 3: minimal,
explicit, asserted switch). The raw pointers are the
behaviour-preserving choice; the old `# Safety` docs moved
into HAL as caller contracts on the fns ("valid switch
frames, SIE off, trap-handler context, target on the
calling hart"). The two clippy lints this shape trips
(`mut_from_ref` on `StaticCell::get_mut`,
`not_unsafe_ptr_arg_deref` on `riscv_trap_handler`) are
`#[allow]`ed at the fn, with the contract stated there —
never crate-wide.

## `KernelStack` design (phase 4)

`hal::task::KernelStack` owns a user task's whole fabricated
kernel stack: the 16 KiB heap `Box`, `kstack_top`, the
`Context`, and the trap frame (inside the box, at
`kstack_top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE`).
`fabricate_user_stack(entry, user_sp, stub_addr)` does the
raw-pointer frame/switch-frame fabrication that used to live
in `Task::new_for_user`; the kernel's `Task` holds a
`KernelStack` (plus a plain `kstack_top: usize` field, which
`schedule()`/`exit_to()` read) instead of `kstack` / `ctx` /
`trap_frame` raw pointers. Safe accessors
(`trap_frame[_ref]()`, `context()`, `kstack_top()`,
`kstack_base()`) are how the scheduler and the tests reach
the frame. Phase 6 settled `blocked_frame`: it was
write-only (written when a task blocked in `msg_recv` and
cleared on wake, never read anywhere — the receiver
completes its own `recv` from the mailbox on resume), so
the field was deleted outright instead of reworked, which
also made `Task` automatically `Send` (pinned by a
compile-time assert in `tasks.rs`).
- `diag.rs` keeps the dump logic; CSR reads come from
  `hal::csr` (host behaviour unchanged: 0s).
- `syscall.rs` / `userspace.rs` use `hal::user::*` for every
  user-buffer access; `blocked_frame` was deleted in phase 6
  (write-only, never read — see the `KernelStack` note
  above), and `Task` is auto-`Send`.

## Phase order (gate green after EVERY phase)

0. Skeleton: HAL crate + workspace member + kernel dep + fmt
   check for `hal/` in `scripts/gate-diag.sh`. Gate green.
1. CSR/SBI/MMIO/time (`csr`, `sbi`, `mmio`; timer.rs,
   diag.rs, sbi.rs call sites).
2. Heap + SpinLock (`heap`; `#[global_allocator]` stays in
   kernel; all `SpinLock` users re-import).
3. vm (`vm`; `userspace.rs` loader call sites).
4. Trap + context + HartCb + stack fabrication (`trap`,
   `context`, `task`, `cell`; `trap.rs`, `tasks.rs`
   switch/schedule paths, `HART_CB`/`SCHEDULERS` statics).
   Hardest phase: `scheduler()` returned `&'static mut
   Scheduler` via unsafe — resolved with the HAL-owned
   `StaticCell` primitive (SIE off, owning hart, never
   aliased; see the `StaticCell` section above).
5. Virtio + devices (`virtio`, `uart`, `plic`, `dtb`;
   blk/gpu/net/vinput/devices call sites; sim doubles move
   with their modules).
6. syscall/userspace/tasks raw pointers (`user`; `syscall.rs`,
   `userspace.rs` loader copies, `Task` holds `KernelStack`,
   `blocked_frame` rework).
7. `#![forbid(unsafe_code)]` on kernel lib + bin, `HAL-SAFETY.md`
   census (every HAL unsafe site + justification + boundary
   rules), final full gate, report.

## Gate

`scripts/gate-diag.sh` with `CARGO_BUILD_JOBS=1`, online
cargo (no `CARGO_NET_OFFLINE`). Expect test counts to grow:
167 baseline + HAL tests as they move in (heap 6, vm ~10,
trap 3, sbi 3, tasks tests that move, etc.). Record the exact
final count in the report. Clippy must stay clean on host lib
and the riscv64 target lib; plain + diag target builds must
pass; the diag ELF is rebuilt by the script.
