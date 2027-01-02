# HAL-SAFETY.md — RustV HAL unsafe census

Date: 2026-12-12. Repo state: HAL split (phases 0–7, 2026-12-10)
merged with upstream M7–M8 (`6974819`) on branch `hal-m7m8`, local
only, nothing pushed. The merge added 6 unsafe sites, all inside
`rustv-hal` with SAFETY comments: `hal/src/dtb.rs` +5
(`memory_region` ×3, `blob_size` ×2 — upstream's ramfix DTB
readers, converted from `pub unsafe fn(*const u8)` to safe
`fn(usize)` mirroring `virtio_mmio_bases`) and `hal/src/heap.rs`
+1 (`heap_end`). This census was re-verified site by site against
the merged tree on 2026-12-12; the counts below match the tree
exactly. The kernel crate carries
`#![deny(unsafe_code)]` in both `kernel/src/lib.rs` and
`kernel/src/main.rs`, so the compiler enforces zero unsafe in the
kernel. The crates use `deny` rather than `forbid` for two reasons:
the two `_start`-called entry points (`rustv_kernel_main`,
`rustv_secondary_main`) genuinely need `#[no_mangle]`, and the bin's
`global_asm!` for `_start` is itself flagged by the `unsafe_code`
lint — and `forbid` cannot be overridden by a scoped `#[allow]`
(rustc E0453); `#[unsafe(no_mangle)]` triggers the same lint.
`deny` still makes any *new* unsafe a hard compile error; the only
`#[allow(unsafe_code)]`s in the kernel crate are the three documented
ones: two on the `#[no_mangle]` entry points, one on the
`mod start;` declaration in `main.rs` (that module contains only the
`_start` assembly — an `#[allow]` on the `global_asm!` invocation
itself does not apply, rustc reports it unused). Every other unsafe
site left in the tree lives in the `rustv-hal` crate (`hal/`), and
every one of them is listed below.

Counts (verified 2026-12-12 by grepping `hal/src/` and classifying
every hit; the only other `unsafe` mentions in `hal/src/` are doc
comments and the deny attributes):

| Kind | Count |
| --- | --- |
| `unsafe {` blocks | 97 |
| `unsafe fn`s | 3 |
| `unsafe impl`s | 5 |
| `#[unsafe(naked)]` attributes | 2 |
| **Total unsafe sites in `rustv-hal`** | **107** |
| Unsafe sites in the kernel crate (`kernel/src/`) | **0** (enforced by `deny(unsafe_code)`; exactly the 3 documented `#[allow(unsafe_code)]`s above) |
| Unsafe sites in userspace `rt` (out of scope) | 42 (raw ecall syscall wrappers — the userspace/kernel boundary, not hardware access; deliberately left alone) |

Line numbers below are a snapshot as of this writing; the `SAFETY`
comments in the code are authoritative per site. The HAL crate denies
`unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, and
`clippy::missing_safety_doc`, so clippy (host + riscv64 target, both in
the gate) enforces that every block below carries a `SAFETY` comment and
every `unsafe fn` carries a `# Safety` doc. Two targeted `#[allow]`s
exist, both documented at the fn, never crate-wide:
`clippy::mut_from_ref` on `StaticCell::get_mut` (returning `&mut` from
`&self` is the point of the type) and `clippy::not_unsafe_ptr_arg_deref`
on the safe `riscv_trap_handler` (the entry asm calls it; the pointer's
validity is the documented caller contract).

## Boundary rules (the contract the kernel upholds)

1. **The kernel never calls an `unsafe fn`.** `deny(unsafe_code)`
   forbids the `unsafe` block the call would need, so every HAL API the
   kernel calls is a *safe* fn. Some hardware operations cannot be made
   unconditionally sound (switching stacks, writing a CSR with an
   address, reading a device register); for those, the HAL fn is safe
   and its soundness rests on a documented caller contract that the
   kernel upholds by construction. Every such contract is listed in
   the per-module sections below.
2. **CSRs are per-hart.** CSR helpers touch only the calling hart's
   CSRs. Callers must not assume a CSR write on hart 0 affects a
   secondary.
3. **Interrupts off through the unsafe paths.** The kernel keeps SIE
   off through yield/switch/unwind (PLAN.md rule 1); the HAL primitives
   that assume no concurrent trap (`StaticCell::get_mut`, the
   schedulers, `HartCb` access) rely on that.
4. **MMIO addresses come from the DTB.** `PhysMmio::open` and
   `virtio_mmio_bases` only ever receive DTB-discovered, identity-mapped
   slot bases. The kernel never invents an MMIO address. The DTB
   readers (`virtio_mmio_bases`, `memory_region`, `blob_size`) only
   ever receive the firmware's `a1` handoff address, or 0.
5. **User addresses come from validated ranges.** `hal::user` copies
   only run on ranges the kernel validated (`Task::buffer_ok`, which is
   strictly stronger than `is_user_va`) or pages the ELF loader just
   mapped, with SIE off on the owning hart.
6. **No `unsafe` in tests outside HAL.** Driver/kernel host tests use
   HAL safe APIs and the `MockMmio`/`Sim*` doubles; the only test-code
   unsafe in the tree is inside HAL (vm.rs test reads, see below).

## Per-module census

### `hal/src/cell.rs` — 2 sites

- `unsafe impl<T> Sync for StaticCell<T>` (line 50). `StaticCell` wraps
  `UnsafeCell<T>`; `Sync` is sound because the only accessor,
  `get_mut`, is governed by the contract below and the type never hands
  out `&T` across harts.
- `unsafe { &mut *self.inner.get() }` in `StaticCell::get_mut`
  (line 88). Contract: the caller runs with SIE off, on the hart that
  owns the cell, and never holds two `&mut`s at once. The kernel
  upholds this: schedulers and `HART_CB` are accessed only on the
  owning hart with interrupts disabled (the per-hart scheduler path).

### `hal/src/context.rs` — 2 sites

- `#[unsafe(naked)]` on `switch` (line 75) and on `enter` (line 122).
  Naked fns are pure assembly; both are *safe* fns taking raw pointers,
  with the old `# Safety` docs adapted as caller contracts: the pointers
  must be valid, aligned `Context`s / trap frames, the target context
  must have been fabricated by HAL (`KernelStack::fabricate_user_stack`)
  or be the idle zero context, and the caller must not hold live
  references across the switch. The kernel upholds this by construction
  (`tasks.rs` only ever passes HAL-fabricated contexts).

### `hal/src/csr.rs` — 13 sites

Thirteen `unsafe { asm!(...) }` blocks (lines 15, 32, 49, 66, 83, 101,
120, 135, 150, 163, 178, 191, 205), one per CSR helper: read/write/set/
clear for `time`, `sip`, `sie`, `sstatus`, `stvec`, `sscratch`, plus
`read_tp`. Each block is a single CSR instruction naming a fixed CSR —
there is no computed CSR number, so no wrong-CSR or privilege fault is
possible from the caller's arguments. On the host (x86_64 tests) these
return 0 / no-op, so kernel host tests keep passing. `stimecmp` is
deliberately **not** read here: it is the Sstc-extension CSR, and reading
it on hardware without Sstc could fault with an illegal instruction;
the kernel programs the timer through SBI TIME and uses
`timer::deadline_on` as the proxy (see `DIAG-M5.md`).

### `hal/src/dtb.rs` — 8 sites

Three safe readers share one trust-boundary contract: `dtb_addr`
must be the firmware's DTB address (the `a1` handoff at boot), or
0, which returns `None`/0 bases without touching memory. Each
reader touches only the header's first 8 bytes until the magic
(`0xd00dfeed`) and totalsize (40..=FDT_MAX_SIZE) validate.

- `virtio_mmio_bases`: `read_unaligned` of the FDT magic (line 130)
  and totalsize (line 137), then
  `core::slice::from_raw_parts(dtb, totalsize)` (line 146). The
  slice is built only after the header checks pass, so the blob is
  a validated FDT header; parsing is then bounds-checked against
  the slice.
- `memory_region` (M7 ramfix, merged 2026-12-12): the same three
  reads (lines 310, 317, 326) to find the `memory` node's first
  `reg` entry — the firmware's own statement of RAM size, so the
  kernel never assumes one. Upstream had this as
  `pub unsafe fn(*const u8)`; the merge converted it to the safe
  `fn(usize)` shape above.
- `blob_size` (M7 ramfix, merged 2026-12-12): header reads only
  (lines 496, 503), returning the blob's `totalsize` for the
  userspace fit check's DTB-overlap test. Same conversion as
  `memory_region`.

### `hal/src/heap.rs` — 35 sites

- `unsafe impl Send for Heap` (line 79). A `Heap` is only ever accessed
  under the `LockedHeap` spinlock (or during single-hart early init),
  so moving it across harts is sound.
- 30 `unsafe {` blocks: 25 in `alloc`/`dealloc` (lines 105–345),
  2 in the lock guards (402, 410, below), and 3 in the
  init/`heap_end`/smoke paths (484, 510, 582). Free-list pointer
  chasing: each block dereferences a `BlockHeader` link that the
  allocator itself installed (blocks come from the free list or
  from `leak_zeroed` arenas), splits or coalesces only within the
  heap arena, and runs with the lock held (or before any hart can
  allocate). Each block carries its own `SAFETY` comment stating
  which invariant covers it.
- `heap_end` (line 510, M7 ramfix, merged 2026-12-12):
  `&__heap_end as *const u8 as usize` — takes the address of the
  linker-script symbol marking the end of the heap reservation;
  the memory there is never dereferenced. The userspace fit check
  uses it as the boundary no program footprint may cross. On the
  host it returns 0 without any unsafe.
- `unsafe impl<T: Send> Sync for SpinLock<T>` (line 368). The lock
  serialises all access; `T: Send` keeps the guarded value movable.
- `unsafe { &*self.lock.data.get() }` / `&mut *...` in the lock guards
  (lines 402, 410). The `UnsafeCell` deref is sound because the guard
  type proves the spinlock is held for the guard's lifetime.
- `unsafe impl GlobalAlloc for LockedHeap` (line 456) with
  `unsafe fn alloc` (457) / `unsafe fn dealloc` (461). The trait
  requires `unsafe`; the impls are thin wrappers over `Heap` under the
  lock, and the `#[global_allocator]` static stays in the kernel
  (`kernel/src/lib.rs`) as a plain static — no unsafe there.
- The init block (484) writes the heap arena bounds and the smoke
  block (582) exercises the allocator; both run once on the boot
  hart before any other hart can allocate.

### `hal/src/mmio.rs` — 11 sites

- `read_volatile` u8/u16/u32/u64 (lines 30, 37, 44, 51) and
  `write_volatile` u8/u16/u32/u64 (lines 58, 65, 72, 79). Each is a
  single volatile access to a caller-supplied address. Contract: the
  address must be a mapped MMIO register or a device-visible guest
  buffer (virtio rings) — the kernel only ever passes DTB-derived
  device bases or guest-buffer addresses it owns.
- `fence()` (line 94) and the barrier helper (line 106): `asm!("fence")`
  wrappers; no memory is touched.
- `leak_zeroed<T>()` (line 127): `Box::leak(Box::new_zeroed().
  assume_init())`. The zeroed box is a valid `T` for the queue-memory
  types it is used with (plain-data structs), and leaking is intended
  (device queue memory lives for the life of the kernel).

### `hal/src/plic.rs` — 0 sites

No unsafe. Address math is plain arithmetic; register access goes
through `hal::mmio`.

### `hal/src/sbi.rs` — 1 site

- `unsafe { asm!("ecall", ...) }` (line 52). The SBI ecall trampoline:
  arguments are passed in registers per the SBI spec, the return is
  `(error, value)`. On the host it returns `NOT_SUPPORTED`. No memory
  is dereferenced; the only assumption is the SBI calling convention,
  which OpenSBI guarantees.

### `hal/src/task.rs` — 5 sites

- `Box::new_zeroed().assume_init()` (line 77) in `KernelStack`
  fabrication: the 16 KiB box is zeroed, then the trap frame and
  context are written explicitly before any use; the box is plain
  data, so zero-init is valid.
- `unsafe { ... }` (line 88) writing the fabricated trap frame's
  entry state (`sepc`, `sp`, `sstatus` with SPP=U, SIE=1) — the frame
  is inside the freshly allocated box, so the writes cannot alias
  anything live.
- `&mut *(self.frame_ptr() as *mut TrapFrame)` (124) /
  `&*(... as *const TrapFrame)` (133). `frame_ptr()` is an address
  inside the task's own owned box; the `&mut` version is only handed
  out while the task is not running on another hart (the scheduler
  owns the task at that point).
- `unsafe { ... }` (line 187) in `fabricate_user_stack`: sets the
  user stack pointer and entry stub address in the frame. Same
  owned-box argument as line 88.

### `hal/src/trap.rs` — 4 sites

- `let frame = unsafe { &mut *frame }` (line 347) in
  `riscv_trap_handler`: converts the raw frame pointer the entry asm
  passes into `&mut TrapFrame`. Contract: the entry asm (moved
  verbatim from the kernel) always passes the kernel-stack trap frame
  for the current trap; one frame per trap, never aliased (PLAN.md
  rule 2). The `#[allow(clippy::not_unsafe_ptr_arg_deref)]` on this fn
  is documented there.
- `core::mem::transmute(handler)` (line 360): restores the registered
  `fn(&mut TrapFrame, usize)` handler from the `AtomicUsize` it was
  stored in by `register_handler`. The transmute is sound because the
  stored value is always a fn pointer of exactly that type, written
  only by `register_handler`.
- `asm!("wfi")` in `halt()` (line 389) and in `wait_for_interrupt()`
  (line 413). `halt()` clears SIE first and loops forever (never
  wakes); `wait_for_interrupt()` is one `wfi` that returns (used by
  the kernel's `park()` loop, which runs with SIE on so the timer tick
  wakes the hart and schedules). `wfi` touches no memory.

### `hal/src/uart.rs` — 4 sites

- `write_volatile(self.reg(offset), value)` (line 117) and the
  read/modify/write blocks (128, 145) plus `write_volatile(... IER ...)`
  (175). All volatile accesses to UART0's registers at the fixed base
  `0x1000_0000` (QEMU virt NS16550A). The base is a constant, the
  offsets are the NS16550A register map, and the divisor math is
  checked in host tests. `UART0` is a single static behind the print
  lock; `write_fmt_unlocked` exists only for the panic handler (a panic
  inside the print lock must still be able to print).

### `hal/src/user.rs` — 7 sites

- `copy_to_user` / `copy_from_user` byte loops (lines 59, 75):
  `ptr::copy_nonoverlapping` between a kernel slice and a user address.
  Contract (documented in the file): the caller validated the range
  (`Task::buffer_ok`, strictly stronger than `is_user_va`) and runs
  with SIE off on the owning hart, so the destination cannot be
  unmapped or raced mid-copy.
- `ptr::read(addr as *const u8)` (87) / `ptr::write(addr as *mut u8, b)`
  (97): single-byte user access, same contract.
- `write_bytes_to_user` (line 111, BSS zeroing) and `write_user_u16` /
  `write_user_u32` (byte-wise little-endian writes, no alignment
  requirement — unlike the old `ptr::write::<u16/i32>`): same contract.
- `user_slice` (157) / `user_slice_mut` (180): build `&'static [u8]` /
  `&'static mut [u8]` from a validated address+length (zero length
  returns an empty slice without touching `addr`). The `'static` is the
  trust-boundary shape (as with `StaticCell::get_mut`), not a promise
  the memory lives forever — the slice must be used synchronously
  inside one syscall. `is_user_va` is deliberately not re-checked
  here: `buffer_ok` already implies it, and the loader's destinations
  are pages it just mapped.

### `hal/src/virtio.rs` — 5 sites

- `pub unsafe fn new(base: usize) -> Self` for `PhysMmio` (line 87).
  Keeps its `# Safety` doc: `base` must be a mapped virtio-mmio slot
  base. The kernel never calls it — it calls the safe
  `PhysMmio::open(base)` instead, whose contract is that `base` is a
  DTB-discovered slot base, identity-mapped (documented in the file
  and in `HAL-DESIGN.md`).
- `read_volatile((self.base as *const u32).add(offset / 4))`
  (line 123) and the write block (128): virtio-mmio register access;
  `offset` is a fixed register offset from the spec, `base` is the
  validated slot base.
- `unsafe impl Send for PhysMmio` (line 139). A `PhysMmio` is a base
  address plus no mutable state; moving it across harts is sound
  because device access is serialised by the driver's lock.
- `unsafe { ... }` (line 366): the `memory_barrier` fence used by the
  virtio transport around descriptor-ring updates.

### `hal/src/vm.rs` — 10 sites

- Seven blocks (lines 220, 251, 270, 291, 303, 330, 356) in
  `map_user_page_in` / `protect_user_page_in` / `map_user_page` /
  `protect_user_page` / `flush_tlb` and the satp switch in `init`:
  raw writes to page-table entries and the `satp` CSR write. Each
  entry write is to a table the mapper allocated or was handed,
  with the index computed from a validated, aligned VA; `init`
  takes the DTB-derived `ram_end` (clamped to `RAM_END`, M7 ramfix)
  and the satp write happens once at boot with the freshly built
  root table. `flush_tlb` is an `sfence.vma` asm block.
- Three blocks in host tests (lines 564, 569, 603): reading back a leaf
  PTE from a table the test's own mapper installed. The first two
  share one `SAFETY` comment ("`l0a` is the table the mapper
  installed"); the third has its own ("`l0` is the table the mapper
  installed").

## What was deliberately left out

- **Userspace `rt`'s 42 unsafe sites** (raw ecall syscall wrappers).
  They are the userspace/kernel boundary, not hardware access; moving
  them would mean changing the userspace ABI, which is out of scope.
- **No behaviour was changed** by any phase of the split; the gate
  (tests, clippy, builds) is the evidence.
- **No HAL site is reachable from the kernel except through a safe
  fn.** The kernel's only `unsafe`-adjacent artefacts are the
  `#![deny(unsafe_code)]` attributes themselves, the three documented
  `#[allow(unsafe_code)]`s (two `#[no_mangle]` entry points, one
  `mod start;` declaration covering only the `_start` assembly — see
  the header of this document), and a few doc comments that mention
  the word "unsafe" in prose. The M8 networking stack
  (`kernel/src/stack.rs`, `kernel/src/netstack.rs`) and the `net`
  userspace service carry no unsafe at all; the net driver's
  register access goes through `hal::mmio` / `hal::virtio` like
  every other driver.

## Gate status at the time of this census

Merged-tree gate (2026-12-12, branch `hal-m7m8`):
`scripts/gate-diag.sh`, **8 passed, 0 failed** — fmt (diag/timer),
fmt (hal/), tests plain and `--features diag-m5`, clippy host and
riscv64 target, plain and diag riscv64 builds. Tests **230/230**:
kernel 148, HAL 58, init 6, initctl 2, net 4, proto 7, rt 4,
seat 1. The merged kernel also booted in the sandbox emulator
(rv64-emu, `-smp 4`, 128 MiB — the size that killed pre-ramfix
M7): RAM/fit-check lines good, seat + net ready, ticks to 400,
zero FAULTs. That is a sandbox boot,
not on-box proof — display frames, the DHCP/ping exchange, and
secondary-hart timers on real QEMU remain owed on the reference machine (see
README.md "Known open items").
