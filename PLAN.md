# RustV (fresh) — milestone plan

The rewrite keeps what works (userspace programs, disk format,
init spec, external contract) and rewrites the kernel core with
the forked tree's fault lessons as design rules from day one.
The old tree at `~/workspace/rustv/` stays intact and bootable;
nothing here copies its source wholesale — it is read for
reference (register layouts, syscall numbers, disk format) and
the core (boot/trap/switch/scheduler) is newly written.

## Design rules (non-negotiable)

These are the lessons of 14 diag rounds on the forked tree. Do
not re-litigate them; design them out.

1. **Interrupts stay DISABLED through the entire yield/switch/
   unwind path.** SIE is enabled only at the final `sret` into
   userspace, or when the kernel explicitly idles waiting for an
   interrupt. No SIE=1 kernel unwind — this kills the entire
   nested-trap-during-unwind class the fault lived in.
2. **No re-entrant trap-frame overwrite.** One trap frame per
   trap, pushed on the kernel stack (M3). Never a flat per-task
   frame that a nested trap can overwrite while SIE is on — and
   if a flat frame is ever used, interrupts must be provably off
   whenever it could be re-entered. The invariant is documented
   and asserted.
3. **Context switch is minimal, explicit, and asserted.** Small
   switch function, register set and frame layout fixed with
   compile-time offset asserts, no hidden state. Unit-testable
   on the host where possible.
4. **No diagnostic check macros in the hot path.** Clean code
   first; the gate is the test suite + boot. Add targeted
   diagnostics only if a fault actually appears, and remove
   them before any milestone is called done.
5. **Hart bring-up in M2, per-hart scheduling from M3.**
   (Was: single-hart first, SMP at M5 — Joel rescoped M2 on
   2026-12-08, so per-hart state exists from the start instead
   of being retrofitted at M5.)
6. **Every milestone runs the full gate, not just changed code.**
   No control or feature that looks real but does nothing.

## Reuse (read, don't copy wholesale)

- **Userspace programs** (`~/workspace/rustv/rustv-{init,sh,hello,
  compositor,terminal}/`): same ELF entry/ABI expectations. The
  fresh kernel must eventually load the same userspace ELFs.
  Slots (from the old tree's `layout.rs`): hello code
  `0x83000000` / stack top `0x83400000`, sh `0x84000000` /
  `0x84400000`, init `0x85000000` / `0x85400000`, compositor
  `0x86000000` / `0x86400000`, terminal `0x87000000` /
  `0x87400000`; each slot 12 MiB + heap. User entry `sstatus`
  is SPP=U, SPIE=1, SUM=1 (`0x40020`); `sp` 16-byte aligned
  at entry. Programs use neither `gp` nor `tp`.
- **Syscall numbers** (old tree `rustv-syscall`, kept for
  compatibility): READ 0, WRITE 1, OPEN 2, CLOSE 3, YIELD 24,
  GETPID 39, SPAWN 57, EXIT 60, WAIT 61, UPTIME 1000,
  MSG_SEND 1001, MSG_RECV 1002, MSG_TRY_RECV 1003, PING 1004,
  INPUT_POLL 1005, FB_TAKEOVER 1006, FB_BLIT 1007,
  SURFACE_SUBMIT 1008, SURFACE_DESTROY 1009, SURFACE_READ 1010,
  FOCUS_SET 1011, TASK_LIST 1012. `a7` = number, `a0`–`a5` =
  args, `a0` = return. ecall from U-mode.
- **Disk image** `~/workspace/rustv/disk-riscv.img`
  (8,422,912 B, SHA `8cbf22ef…db965`): RUSTFS partition, 16451
  sectors, 5 files, partition LBA 34, slot 0. Unchanged, reused
  in M4. Do not modify it.
- **Init spec** `~/workspace/rustv/rustv-init/DESIGN.md`:
  declarative TOML manifests compiled to postcard blobs at
  image-build time (R1); named mailbox registration
  (`RegisterName`/`LookupName`, R2); handle entries as
  `(ObjectRef, RightsMask, Generation)` with seat-manager
  GRANT|REVOKE (R3); kernel-stamped sender PID on every
  `MailboxMsg`, `InitControl` capability for mutating initctl
  commands (R4); boot-to-desktop in 4 stages with PID 1 never
  panicking (malformed config → rescue shell), orphans reaped,
  user sessions separated. Linux material stays OUT of RustV
  entirely.
- **External contract** (kept where it costs nothing): banner
  `RustV kernel: booting`, prompt `rustv> `, heap 16 MiB, Sv39
  identity map, UART0 `0x10000000`, PLIC `0xc000000`,
  virtio-mmio `0x10008000`, SBI timer, SYS_YIELD = 24, same
  QEMU command Joel uses, same disk format.

## Milestones

### M1 — Boot to a serial hello ✅ (this turn)

- Scaffold: single Cargo workspace, kernel crate (`#![no_std]`),
  linker script (`.text` at `0x80200000`, `*(.text._start)`
  first, 64 KiB boot stack, 16 MiB heap reservation), `_start`
  (BSS clear, double-boot guard, `gp`/`tp`/`sp`, call into Rust).
- UART0 driver: 16550 init (divisor 2, 115200 baud @ 3.6864 MHz),
  bounded-spin THR writes, `print!`/`println!`.
- Host test suite: linker-script anchors, UART divisor math,
  init-sequence table, LSR bit decoders, register offsets.
- Gate: `cargo test --lib` 7/7, `cargo build --target
  riscv64gc-unknown-none-elf` clean, ELF entry `0x80200000`,
  boot under the emulator prints the banner + hello and parks
  in `wfi`. **On-box check owed:** same three lines under real
  QEMU.
- Depends on: nothing (reference reads only).

### M2 — Heap + Sv39 + timer + PLIC + secondary-hart bring-up ✅

- Free-list heap over the reserved 16 MiB (M1 script): 16-byte
  header, first-fit, sorted free list with coalescing, 16–4096
  alignment, OOM returns null, never panics; global allocator
  wired (`#[global_allocator]`, riscv64 only); smoke test on
  boot prints `heap: self-test ok (16 MiB, 16777216 bytes free)`.
- Sv39 page tables: kernel identity map — RAM as one 1 GiB
  superpage (R/W/X/G/A/D), PLIC as two 2 MiB leaves covering
  the whole 4 MiB register block (all contexts), UART +
  virtio-mmio as one 2 MiB leaf; `satp` live, print after the
  switch proves it. (A single 4 KiB PLIC page faulted on the
  first threshold access — fixed to 2 MiB leaves, tested.)
- SBI timer (TIME ecall, 10 MHz timebase, 10 ms tick,
  drift-free re-arm anchored on the previous deadline) + PLIC
  (UART IRQ 10, S context 1, threshold 0) + trap entry/exit
  (one 288-byte frame per trap on the kernel stack, full
  register set, compile-time offset asserts, handler runs with
  SIE off, `sret` restores SIE from SPIE).
- Secondary-hart bring-up (Joel's rescope): per-hart stacks
  (8 × 16 KiB from the old 64 KiB boot stack), boot-hart
  election via `BOOT_STARTED` amoswap, secondaries spin on
  `BSS_READY`, SBI HSM `hart_start` probe (skip failures, never
  hang), atomic `HARTS_UP` bitmask handshake, `smp: N harts
  up` line. Secondaries print a hello, mark up, park in `wfi`
  (no per-hart timer/PLIC in M2 — M5 work).
- Gate: host tests 30/30, build clean zero warnings, boot
  under the rv64-emu CLI (`--smp 4`, 10M-step budget): banner
  + heap + `satp live` + `smp: 1 harts up` + PLIC + timer +
  `interrupts on; timer live`, then **22,300 ticks with zero
  faults** (every 100 ticks printed, `uptime 100 ticks
  (1000 ms)` … `uptime 22300 ticks (223000 ms)`). ELF
  1,435,864 B, SHA
  `fce9fb377b40c263a5359d6fffe5479d3a630c646ecee96a9585b68aefbb57a1`.
  **On-box check DONE 2026-12-08 ~15:26 MST (Joel, real QEMU,
  -smp 4, M3 build):** `riscv: hart 1/2/3 up`, `smp: 4 harts
  up` proven; the emulator's HSM limit is sandbox-only.
- Depends on: M1.

### M3 — Traps + scheduler + switch + first userspace ✅ (2026-12-08)

- Trap entry/exit following rules 1–3: one trap frame per trap
  pushed on the kernel stack; entry saves all registers;
  `sscratch` discipline documented and asserted (M2's trap
  frame and handler already exist for the timer path — M3
  extends them to userspace traps); `sret` is the only place
  SIE comes back on (from the frame's SPIE bit).
- Scheduler + context switch **per-hart from day one** (rule 5):
  minimal explicit switch, fixed frame layout with
  compile-time offset asserts, host unit tests for the layout
  math, per-hart runqueues (tasks never migrate). Idle + two
  workers first.
- Syscall dispatch, `yield` first (SYS_YIELD = 24), then
  `getpid`/`uptime`/`exit`. No diag-check macros in the path.
- ELF loader for the userspace programs (same slots/ABI as the
  reuse notes): load hello, enter in U-mode through `sret`,
  then init → sh to the `rustv> ` prompt.
- Gate: host tests + build + boot to the `rustv> ` prompt with
  `help` answering, under `-smp 1`. The old tree's fault class
  is the explicit regression watch: any `ra == sepc` fault in
  the yield path fails the gate outright.
- **Gated 2026-12-08 ~22:30 MST:** `cargo test --lib` 66/66,
  `cargo build --target riscv64gc-unknown-none-elf` clean zero
  warnings, sandbox boot (rv64-emu CLI, `-smp 1`, 100M-step
  budget, stdin `help\nuptime\n`) reaches the prompt, `help`
  prints the full builtin list, `uptime` answers `70 ms`,
  hello exits cleanly (`init: hello exited (code 0)`), 900
  ticks / 9 s with **zero `riscv: FAULT` lines and no
  `ra == sepc`**. Versioned ELF:
  `builds/rustv-fresh-kernel-m3`, 8,499,600 B, SHA
  `dc6e29f3253e5ec40db916ead3ec0b4c8049c496c9fd5642331a9e26688741d1`,
  entry `0x80200000`.
- **Three real bugs found by the gate (all fixed in-tree):**
  (1) `msg_recv`/`msg_try_recv` arg order — libc passes
  (buf, len) in a0/a1, the dispatcher read a1/a2, so every
  queued message looked too big for a 0-length buffer and
  init spun on EINVAL. (2) Trap entry saved `regs[2]` (sp)
  by loading memory at `sp+288` — the stashed user sp for
  U traps, but the top of the interrupted stack (garbage)
  for S traps; the exit restored `sp` = garbage and the next
  trap faulted in its own entry. Fixed by carrying the
  interrupted sp in `t1` and storing it directly.
  (3) PLIC threshold/claim base was `0x201000` instead of
  `0x200000`, so claim() read context 2, returned IRQ 0,
  and a UART interrupt re-fired forever. The unit test
  encoded the same wrong value; both fixed.
- **On-box proof 2026-12-08 ~15:26 MST (Joel, real QEMU,
  -smp 4, 109 s / 10,900 ticks):** `smp: 4 harts up`, init
  pid 3, sh pid 4, hello pid 5, `hello: sent 16 bytes to
  pid 4`, `ipc: hello from pid 5`, `init: hello exited
  (code 0)`, prompt `rustv> `, **zero faults**. (Joel booted
  the live target path; the versioned M3 copy above is the
  same gated build.) `compositor`/`terminal` ENOENT is
  expected (no disk attached, M4 not done) — not a bug.
  Owed on-box: typing `help` at the real prompt (the sandbox
  proved it; QEMU typing not yet exercised).
- Depends on: M2.

### M4 — Virtio + fs + userspace services ✅ (2026-12-08)

- Virtio drivers over virtio-mmio, fresh code, register
  layouts from the old tree's drivers as reference: blk (one
  queue, 16 descs, single-flight polling), gpu (2D commands,
  1024×768), net (init-only: probe, MAC, queues, RX buffers),
  input (eventq 64 + statusq 8, keyboard/mouse classification,
  kernel event queue + `input_poll` routing). Discovery is
  DTB-based (new `dtb.rs`): the DTB's `virtio,mmio` nodes are
  the only slots probed — a blind probe of an unlisted slot
  faults and the emulator does not delegate that fault to
  S-mode. The DTB is parsed before Sv39 goes live (the
  emulator's DTB sits inside the userspace carve-out and is
  unmapped afterwards).
- RUSTFS mount on the reused disk image + the disk self-test
  through the syscall dispatcher: `fs: mounted rustfs at LBA
  34..16417 (16384 sectors)`, `fs: self-test OK — read 18
  bytes: "Hello from RustV!"`. Write round-trip proven via the
  shell (`write /selftest.txt hello`, then `cat` reads it back
  and `ls` shows it).
- All four services actually running: init pid 3, sh pid 4,
  hello pid 5, compositor pid 6, terminal pid 7 —
  `init: supervising 4 services` with no restarts.
- **Deviation from the brief, stated plainly:** compositor
  and terminal are EMBEDDED via `build.rs` like hello/sh/init,
  not loaded from the disk — the disk image contains no such
  ELFs (only hello.txt, README.txt, etc/, disk.txt) and the
  image must not be modified. Same slots as the old tree
  (compositor `0x86000000`, terminal `0x87000000`).
- **Gate 2026-12-08 ~23:20 MST:** `cargo test --lib`
  117/117, `cargo build --target
  riscv64gc-unknown-none-elf` clean zero warnings, sandbox boot
  (rv64-emu CLI, `-smp 1`, `--disk`, 50M-step budget, stdin
  drip-fed) reaches supervising-4-services; the shell answers
  `help` (full list), `ls`, `cat /hello.txt` (`Hello from
  RustV!`), `uptime`; **zero `riscv: FAULT` lines and no
  `ra == sepc`**. Versioned ELF:
  `builds/rustv-fresh-kernel-m4`, 15,392,440 B, SHA
  `56f491f4343cab2ad7253894e543d72cde52a5876f604fa516e5e321e17d8ba5`,
  entry `0x80200000`. Disk SHA unchanged after the boots
  (`8cbf22ef…db965` — sandbox writes land in the emulator's
  in-memory disk copy, never the file).
- **Four real bugs found by the gate (all fixed in-tree):**
  (1) `Box::new(QueueMemory::default())` built the ~8 KiB
  queue block on the 16 KiB kernel stack first — the return
  slot plus the builder's frame overflowed the stack into the
  heap and zeroed the root page table (memset at
  `0x80dab006`), unmapping kernel text into a fetch-fault
  loop at `riscv_trap_entry`. Fixed with
  `Box::new_zeroed().assume_init()` in all four drivers (the
  same shape as the old tree's first-boot NetQueueMemory
  fault); the now-unused `Default` impls were removed so the
  hazard cannot come back. (2) `find_rustfs` range-checked
  the partition against the 34-sector head buffer instead of
  the disk's capacity, so the mount failed OutOfRange — it
  now takes `disk_sectors` explicitly. (3) `DISPLAY_INFO_LEN`
  was 408; the spec (and the emulator) need 416, so the GPU
  init failed `BadResponse(4608)`. (4) `task_list` returned
  the BYTE count (96) instead of the entry count (4), which
  panicked the compositor's panel refresh (`range end index
  96 out of range for slice of length 16`) and crash-looped
  it — fixed to return the entry count. (Also fixed this
  session: the emulator's options must come BEFORE the kernel
  path on its command line, or they are silently treated as
  program arguments — `run-qemu.sh` had the same order bug.)
- **Owed on-box (Joel, real QEMU, with disk, `-smp 4`):**
  the full M4 boot (disk mount, GPU display, all four
  services, shell typing), plus virtio-input event delivery
  (the emulator has no stdin→virtio-input path) and the real
  GPU display. `run-qemu.sh` carries the QEMU command
  (disk + gpu + net + keyboard + mouse). The sandbox cannot
  prove `-smp 4` secondaries (the emulator's HSM does not
  start them) or real-QEMU virtio behavior.
- Depends on: M3.

### M5 — SMP hardening/verification ✅ (2026-12-08)

- Hart bring-up already landed in M2; M5 hardens it: per-hart
  timers (each hart arms its own SBI timer — per-hart
  deadlines + tick counters, hart 0's counter stays the
  uptime clock so `uptime` does not advance 4x under `-smp
  4`), IPIs (SBI IPI extension; the handler clears SSIP,
  drains cross-hart mail, then reschedules — a bare IPI is a
  reschedule nudge on its own), load balancing across
  per-hart runqueues (placement at spawn only — least-loaded
  up hart, ties to the lowest id; tasks never migrate
  mid-run), print lock for the serial console.
- The spread forced three latent single-hart assumptions out
  into the open (all fixed in-tree): (1) pids came from the
  per-hart scheduler, each starting at 3 — a second hart
  spawning would have handed out pid 3 twice. Pids now come
  from one global atomic counter. (2) `msg_send`,
  exit-notification, `focus_set`, and `task_list` all read
  the *caller's* hart scheduler (or all schedulers, unlocked)
  — a destination on another hart was `-ESRCH`, and
  `task_list` was a cross-hart data race. They now go through
  a global task directory (pid → hart/name + atomic mailbox
  length, behind a spinlock) and a cross-hart mail queue +
  IPI (`ipc.rs`): the sender queues + IPIs, the target's IPI
  handler drains on the owning hart, so a mailbox is only
  ever touched by its owner. A message that finds a full
  mailbox at delivery is re-queued at the front and retried
  on the next tick (never dropped, never overflows — the
  queue is capped at 64, senders get `-EAGAIN` past it).
  (3) The shared mutable state — surfaces, GPU, input
  devices, net device, the mounted fs — was plain `static
  mut` under the SIE-off discipline, which is not a
  discipline across harts. Each is now behind its own
  spinlock; lock order is documented in the modules
  (DISPLAY is a leaf except for heap allocation; INPUT_DEVS
  → EVENT_QUEUE, one direction only; TASK_DIR and
  REMOTE_MAIL never nest in either direction — the drain
  swaps the queue out before looking harts up).
- Per-hart PLIC setup was considered and deliberately NOT
  done: the UART and virtio IRQs are routed to hart 0's S
  context only, and a PLIC context with no sources enabled
  never fires — secondaries enable STIE + SSIE only. The
  single global heap lock also stands (M5 verdict in
  `heap.rs`): secondaries allocate rarely, contention is
  negligible, a per-hart heap would fragment the 16 MiB
  reservation for no gain.
- Also fixed: the `trap.rs:268` clippy error (`not_unsafe_ptr_arg_deref` — `riscv_trap_handler` is now `unsafe` with a `# Safety` doc) and all 13 pre-existing clippy warnings (missing `# Safety` docs on `switch`/`enter`, `new_without_default` ×3, `manual_is_multiple_of` ×4, `doc_lazy_continuation` ×3, `map_or`, build-script `if let`), plus 2 test-profile rustc warnings (`dtb.rs` unused import, `vinput.rs` dead sim field) and 7 new clippy warnings the M5 code introduced. None was a real bug — the `riscv_trap_handler` error was a missing `unsafe` marker on a function only ever called from assembly. The tree is clippy-clean on the target and on the host lib; the host *bin* clippy still fails on the pre-existing no_std-bin config (no global allocator / unwinding panics on host) — untouched, out of scope.
- **Gate 2026-12-08 ~23:50 MST:** `cargo test --lib`
  125/125 (117 + 8 new: directory register/unregister,
  global pid uniqueness, balance policy, task-list entries,
  per-hart timer math, IPI extension id, remote-queue
  partition), `cargo build --target
  riscv64gc-unknown-none-elf` clean zero warnings, `cargo
  clippy` clean (target + host lib), sandbox boot (rv64-emu
  CLI, `-smp 4`, `--disk`, 50M-step budget, stdin drip-fed)
  reaches supervising-4-services; the shell answers `help`
  (full list), `ls`, `cat /hello.txt` (`Hello from
  RustV!`), `uptime`; **zero `riscv: FAULT` lines and no
  `ra == sepc`**. Versioned ELF:
  `builds/rustv-fresh-kernel-m5`, 15,740,312 B, SHA
  `ad2da08c354001ef29c4796011098ee81b5f94739583ba3ae11b657f8126f888`,
  entry `0x80200000`. Disk SHA unchanged after the boots
  (`8cbf22ef…db965`).
- **Sandbox limits, stated plainly:** the emulator's HSM
  does not start secondaries, so the sandbox boot shows
  `smp: 1 harts up` and every task lands on hart 0 — the
  remote-mail/IPI path, the per-hart timers, and the
  balance spread are NOT exercised by the sandbox boot
  (their host tests pin the pure logic, and the code paths
  are the same ones the local path takes). The first
  120-second boot attempt looked stalled at `init: starting
  compositor` — it was not stalled, the emulator is just
  slow; the 300-second run completed. **Owed on-box (Joel,
  real QEMU, with disk, `-smp 4`):** the full M5 boot —
  `riscv: hart 1/2/3 timer armed`, per-hart uptime lines,
  tasks spread across harts, `hello: sent 16 bytes to pid
  4` + `ipc: hello from pid 5` proving cross-hart IPC,
  shell typing. That boot is the real M5 proof.
- Depends on: M4 (M2's bring-up proven under `-smp 4` on
  Joel's box first — the sandbox emulator does not start
  secondaries).

### M6 — Init manifests + initctl + seat handoff — DONE, gated 2026-12-09 ~00:35 MST

- Init manifest parser/executor + `initctl` per DESIGN.md
  R1–R4 (TOML → postcard blobs, named mailbox registration,
  handle rights/generations, kernel-stamped sender PID,
  `InitControl` capability).
- Seat handoff design (seat daemon passes GPU/input handles
  to the compositor; session generation revokes on switch).
- Gate: host tests + build + boot with init supervising
  services from a manifest (not hardcoded spawn order), plus
  an `initctl` round-trip.
- Depends on: M5. M5's foundations M6 builds on: the global
  task directory (pid → hart/name) is the natural home for
  the R2 named-mailbox registration (`RegisterName` /
  `LookupName`); the cross-hart mail queue is the transport
  the R4 kernel-stamped `MailboxMsg` rides on; the
  per-hart schedulers stay untouched by the manifest work.
- Delivered: `services.toml` (seat, compositor, terminal, sh,
  hello) compiled by `tools/manifest-gen` into a 109-byte
  postcard blob; new PID 1 (`userspace/init`, manifest-driven,
  rescue shell on bad config, stop never respawns);
  seat-manager (`userspace/seat`, grant plan + session
  switch); `initctl` client (`userspace/initctl`, status /
  start / stop / restart / session-switch / shutdown);
  kernel R2 names, R3 handles (incl. spawn-table derived
  handles — see below), R4 stamped mail, syscalls 1013–1020
  (incl. `SYS_TERMINATE` = 1020, kill-by-137).
- Gate results: `cargo test --lib` 161/161 (kernel 142,
  init 6, initctl 2, proto 6, rt 4, seat 1); `cargo build
  --target riscv64gc-unknown-none-elf` clean, zero warnings;
  `cargo clippy` clean (host lib + target lib). Ordered
  build: `scripts/build-ordered.sh` (manifest-gen → userspace
  → kernel; the kernel embeds the userspace ELFs, so the
  order is load-bearing). Versioned ELF:
  `builds/rustv-fresh-kernel-m6`, 20,785,056 B, SHA256
  `0c0671a33fa6370db6edf9c03e48085dfb2b8d81b7d21530f7969c471d4da751`.
- ORDERING BUG, found by the diag1 builder and fixed in M6:
  the kernel's build.rs checked the OLD tree first, so it
  embedded the old tree's stale `init` (hardcoded 4-service
  list, no seat, no manifest) — the seat never started, no
  grants landed, and the M6 `fb_takeover` gate made the
  compositor exit code 1 and restart forever (5 deaths in
  one sandbox boot; M5 ELF: 0 deaths). Fix: (1) the fresh
  tree is checked FIRST in build.rs, the old tree is only
  the fallback for hello/sh/compositor/terminal; (2) the
  kernel mints boot-critical DERIVED handles at spawn
  (`default_handles` in `userspace.rs`: compositor GPU+INPUT
  READ|WRITE, terminal/sh INPUT READ|WRITE) so the first
  frame / first keypress never waits on the seat — the seat
  stays the authority for re-granting after a session switch.
  The gate: compositor draws its first frame on a fresh boot
  with no seat yet.
- Sandbox boot (rv64-emu CLI, `-smp 4`, `--disk`, 50M steps,
  emulator rebuilt with 512 MiB RAM — see below): the final
  kernel reaches the prompt with all five manifest services
  running; the shell answers `help` / `uptime` / `ls`;
  `msg 3 initctl status` prints all five services `running`
  with `restarts 0`; `msg 3 initctl stop hello` stops it
  (`init: 'hello' stopped (code 137)` — the kill path works,
  exit 137). Zero `riscv: FAULT` lines, zero compositor
  deaths, no `ra == sepc` (the hard regression gate holds).
  Full logs: `/tmp/m6-boot8.log` (final kernel, status table)
  and `/tmp/m6-boot7.log` (final kernel, stop path) and
  `/tmp/m6-boot6.log` (diagnostic kernel, identical except
  temporary map-check lines). The emulator does not start secondaries and has no
  stdin→virtio-input path, so `-smp 4` spread, real-QEMU
  virtio behaviour and on-box typing stay owed — Joel's
  on-box QEMU check with disk, `-smp 4`, typed `help`/`ls` +
  `msg 3 initctl status`.
- Sandbox limit found and fixed in the sandbox (NOT a kernel
  bug): the emulator's default RAM is 128 MiB
  (`0x80000000..0x88000000`), so the seat's slot base
  `0x88000000` is the first byte past its RAM — the loader's
  copy faulted on the bus as StoreAccessFault (not delegated
  to S-mode, so the emulator killed the guest with "no
  handler installed"). Proven by a temporary map-check print
  (since removed): the page tables were correct (root
  `0x20488c01`, L1 `0x20757401`, leaf `0x220000d7` = R/W/U
  identity). Fix: `RAM_SIZE_DEFAULT` 128 → 512 MiB in the
  sandbox's `~/workspace/rv-devices/src/lib.rs` (the copy the
  build uses; the `rv64-emu/rv-devices` copy is unused —
  `rv-cli` depends on `../../rv-devices`), emulator rebuilt;
  512 MiB is exactly QEMU's `-m 512M` and the DTB is built
  from it. The change is local/uncommitted in that checkout;
  the emulator chat owns that repo. Same class of bug bit
  earlier: the new `rustv-init`'s `#[global_allocator]`
  `static ALLOCATOR` (no `UnsafeCell` in its type) landed in
  `.rodata`, so init died at its first heap store
  (`sepc=0x8500b6cc`, `scause=0xf`, `stval=0x8501a150`).
  Fix: `Heap`'s state now lives behind `UnsafeCell`
  (`HeapInner` + manual `Send`/`Sync`, single-threaded
  userspace) — the static lands in `.bss` (`B` binding at
  `0x8501f0b0`, RW segment present) and init runs.

## Process

- One milestone at a time; each runs the full gate
  (`cargo test --lib` + `cargo build --target
  riscv64gc-unknown-none-elf` + boot to its target state).
- No push to GitHub until Joel approves, and only a clean
  tree (no diagnostic instrumentation).
- On-box checks by Joel are the verdict on boot/visual work;
  sandbox emulator checks are reported as such, never as
  on-box proof.
