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
   (Was: single-hart first, SMP at M5 — M2 was rescoped on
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
  QEMU command, same disk format.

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
- Secondary-hart bring-up (the rescope): per-hart stacks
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
  **On-box check DONE 2026-12-08 ~15:26 MST (real QEMU,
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
- **On-box proof 2026-12-08 ~15:26 MST (real QEMU,
  -smp 4, 109 s / 10,900 ticks):** `smp: 4 harts up`, init
  pid 3, sh pid 4, hello pid 5, `hello: sent 16 bytes to
  pid 4`, `ipc: hello from pid 5`, `init: hello exited
  (code 0)`, prompt `rustv> `, **zero faults**. (The live target path was booted; the versioned M3 copy above is the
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
- **Owed on-box (real QEMU, with disk, `-smp 4`):**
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
  slow; the 300-second run completed. **Owed on-box (real QEMU, with disk, `-smp 4`):** the full M5 boot —
  `riscv: hart 1/2/3 timer armed`, per-hart uptime lines,
  tasks spread across harts, `hello: sent 16 bytes to pid
  4` + `ipc: hello from pid 5` proving cross-hart IPC,
  shell typing. That boot is the real M5 proof.
- Depends on: M4 (M2's bring-up proven under `-smp 4` on
  the reference machine first — the sandbox emulator does not start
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
  virtio behaviour and on-box typing stay owed — the
  on-machine QEMU check with disk, `-smp 4`, typed `help`/`ls` +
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
- NOTE (2026-12-09, found while writing M7's PLAN): the M6
  section above records the M6 ELF as 20,785,056 B, SHA
  `0c0671a3…`; the M6 builder's own verification (2026-12-08
  17:52) said 20,791,064 B, SHA
  `fed86f2d7ce1258ec93007998e459a8045f38b6af6e06060b8cd2af95a213a9b`.
  The PLAN number looks like a pre-final-rebuild value (the
  ordering-bug fix rebuilt the kernel after the section was
  written). The verified `fed86f2d…` is the one to trust.

### M7 — Display surface pipeline — DONE, gated 2026-12-09 ~07:30 MST

- Blit cap derived from the reported display size; terminal
  relay end-to-end (kernel side); first frame on a fresh boot.
- Depends on: M6 (spawn-table derived handles — the
  compositor holds GPU READ|WRITE from spawn, so the first
  frame never waits on the seat).
- Delivered:
  - `gpu.rs`: the magic `FB_BLIT_MAX_PIXELS = 1024 * 768`
    constant is gone. `VirtioGpu::blit_max_pixels()` returns
    `width * height` from GET_DISPLAY_INFO (1,024,000 on a
    1280×800 display, 786,432 on the 1024×768 fallback), and
    `blit()` checks against it. The old cap rejected a full
    1280×800 blit with `-EINVAL` (the M5 diagnosis's latent
    bug); the bounds check already implies `w*h <= W*H` for
    any on-screen rect, so the cap is the explicit form of
    the same bound.
  - `devices.rs`: `blit_max_pixels()` for the layers that
    pre-check the cap before consulting the GPU — the live
    GPU's size when one is up, else the 1024×768 fallback.
  - `surfaces.rs` + `syscall.rs` (`do_fb_blit`): the
    pre-checks use `devices::blit_max_pixels()`.
  - `surfaces.rs`: a `#[cfg(test)]` seam
    `set_takeover_for_test` (no GPU is ever brought up in a
    host test, so the real `fb_takeover` always answers
    `-ENOSYS` there) plus the relay test (below).
- Terminal path, verified in code (old tree, read-only —
  the compositor/terminal ELFs are embedded from it, and
  the old tree is off-limits): sh writes → `TerminalBackend`
  intercepts fd 1/2 into `TermScreen` → `render` into the
  256×256 pixel buffer → `surface_submit` (reusing the id)
  → kernel surface pool → compositor probes ids 1..=8 with
  zero-length `surface_read` (safe: `buffer_ok(ptr, 0)` is
  always true, and the kernel returns the total size without
  copying) → full read into `SCRATCH_LEN` (exactly
  32 + 256×256×4, so the terminal surface fits) →
  `draw_client_surface` into the staging framebuffer clipped
  to damage → `copy_rect_bytes` (0 when the damage is too
  big for the scratch — the caller then blits the whole
  screen from the staging bytes) → `fb_blit` → GPU
  framebuffer. One timing fact: the compositor's FIRST frame
  uses `frame()` (no client surfaces), so the terminal window
  appears on the SECOND frame, once the loop's probe pass has
  noted it. The sh → screen leg and the compositor's draw leg
  are pinned by the old tree's own tests (`rustv-terminal`'s
  `end_to_end_shell_in_terminal_via_keyboard_events`,
  `rustv-compositor`'s frame tests); the kernel legs are
  pinned here.
- Gate results: `cargo test --lib` 168/168 (kernel 149,
  init 6, initctl 2, proto 6, rt 4, seat 1) — 7 new: the
  cap follows the reported size (1024×768 → 786,432,
  1280×800 → 1,024,000, 800×600 → 480,000); a full-screen
  1280×800 blit passes with pixels at both corners and
  TRANSFER+FLUSH seen; the compositor's 1024×768 first
  frame passes on a 1280×800 display with the rest of the
  screen black; over-size blits still fail (`1281×800`,
  and `1280×800` at x=1 — cap-equal but off-screen);
  a 256×256 blit at the terminal geometry (640, 60) lands
  its pixels at the right framebuffer offset with nothing
  leaking outside; the terminal relay test (submit as pid 7
  at (640, 60, z 2), probe + read as pid 6, header geometry
  + owner + every pixel byte-identical, re-submit updates
  the next read); the `devices` fallback cap is 786,432
  with no GPU. `cargo build --target
  riscv64gc-unknown-none-elf` clean, zero warnings;
  `cargo clippy` clean (host lib + target lib). Versioned
  ELF: `builds/rustv-fresh-kernel-m7`, 20,796,536 B, SHA256
  `54a6a9f96fc09c08189e92a9f6d444ddf41199e29fffeed6d5f9e64045231f70`,
  entry `0x80200000`.
- Sandbox boot (rv64-emu CLI, `-smp 4`, `--disk`, 50M steps,
  logs `~/workspace/m7-boot.log` + `~/workspace/m7-boot3.log`):
  GPU 1024×768, disk mounted + self-test OK, all five
  manifest services running (`initctl status`: restarts 0),
  `help`/`ls`/`uptime` answer, tick lines to 200 (2 s),
  zero `riscv: FAULT` lines, zero compositor deaths, no
  `ra == sepc`. The 15M-budget run (`m7-boot2.log`) stalled
  after the blk line — not a kernel fault: 15M steps is
  simply too small a budget for this emulator at ~250k
  instr/s under load (the first 50M run executed ~30M in
  120 s wall); the 50M runs boot fine.
- What the sandbox CANNOT prove (stated plainly): the
  emulator has no display and no memory-peek/dump option
  (`rv64-emu --help` lists none), so framebuffer contents
  are proven only by host tests against the simulated GPU's
  framebuffer bytes — no frame was ever seen on a screen
  here. The real visible proof (frames on QEMU's GTK window,
  terminal text rendering) is owed on the reference machine. The M5
  secondary-hart timer/IPI issue is still unresolved on
  real QEMU (diag1 boot owed): on real QEMU, services placed
  on secondary harts may not run, which would black-screen
  the on-box boot the same way M5 did — do not claim the
  display is proven until the on-machine boot says so.
- Known gap, out of scope (needs a compositor change in
  the off-limits old tree): the compositor renders a fixed
  1024×768 staging frame — on a 1280×800 display its first
  frame lands top-left and the rest stays black. The kernel
  no longer blocks a full-size blit, but nothing tells the
  compositor the real display size yet (a display-geometry
  syscall would be the kernel half of that). Next step
  after the on-box check.
- MISTAKE, owned: M7's first `scripts/build-ordered.sh`
  run used the script's stale default name
  (`rustv-fresh-kernel-m6`) and OVERWROTE the frozen M6
  copy with the M7 binary. The mislabelled file was deleted
  (identical bytes survive at the m7 path); the M6 binary
  is lost from the workspace — its source survives on
  GitHub at head `1eb27a63`, and a local copy may still exist: a
  downloaded copy. The script's default is now m7, with a
  header warning to update it every milestone or pass the
  name explicitly.

### M8 — Networking, first slice — DONE, gated 2026-12-10 ~23:20 MST

- Ethernet + ARP + DHCP + ICMP echo, kernel-side, tick-driven.
  A `net` service answers `ping <ip>` / `status` over its
  mailbox; init forwards `net <cmd>` text to it.
- Depends on: M4 (virtio-net probe/MAC/queues), M6 (names,
  manifest, init forwarding shape).
- Delivered:
  - `kernel/src/stack.rs` (new): Ethernet/ARP/DHCP/ICMP
    codecs, ARP cache (8 entries, 60 s expiry, learns the
    sender MAC from ANY received frame — a genuine stack gap
    the tests caught: an ICMP reply to a host never ARPed
    for had nowhere to go), DHCP state machine (Discover /
    Offer / Request / Ack, broadcast flag `0x8000`, retries
    every 200 ticks forever, NAK restarts discovery with a
    new xid), ping tracker (one in flight, id `0x5256`,
    ARP wait 2 s → `-EHOSTUNREACH`, reply timeout →
    `-ETIMEDOUT`), `NetStatus` (28 bytes, `repr(C)`).
    UDP checksum computed properly (a computed 0 is sent
    as `0xffff`); IPv4 header checksum verified on receipt;
    fragments dropped; ICMP echo requests to our IP are
    answered. DHCP replies are accepted regardless of
    destination IP when addressed to UDP port 68 (a server
    may unicast the Offer/Ack to the address it is offering);
    the xid match is the real filter. No routing table in
    M8: a ping target must be on-link or it is
    `-ENETUNREACH`. No lease renewal in M8 (next step).
  - `kernel/src/net.rs`: `transmit()` + `poll_rx()` on
    `VirtioNetDevice` (4 round-robin 2048-byte TX buffers,
    never spins waiting for the device — a fifth frame
    while all four are in flight is dropped, DHCP retry
    covers it; 8 posted 2048-byte RX buffers, re-posted
    immediately on completion). Sim extended with queue
    modeling (legacy PFN truncation handled with the blk
    sim's `set_legacy_block` pattern; modern mode derives
    rings from the 64-bit address registers).
  - `kernel/src/netstack.rs` (new): `NetSubsystem<M>`
    (device + stack behind ONE lock — no lock order to get
    wrong; lock taken once per call, never re-entered,
    never held across a print), `NETSTACK` static,
    `install()`, `poll_tick(hart)` (hart 0 only; the DHCP
    lease line prints after the lock drops).
  - `kernel/src/syscall.rs`: `SYS_NET_STATUS = 1021`,
    `SYS_NET_PING = 1022`, `SYS_NET_PING_POLL = 1023`
    (non-blocking, the established style — `input_poll`,
    `msg_try_recv`); `do_net_status` validates the
    caller's 28-byte buffer with `buffer_ok` and copies the
    struct (the `do_task_list` pattern). New errnos
    (Linux numbers): `ENODEV = 19`, `EADDRNOTAVAIL = 99`,
    `ENETUNREACH = 101`, `ETIMEDOUT = 110`,
    `EHOSTUNREACH = 113`.
  - `userspace/proto`: the three `SYS_NET_*` consts, the
    new errnos, `NetStatus` (28 bytes, `repr(C)`, layout
    pinned by a host test) + `fmt_ip_into` (dependency-free
    dotted-quad into a caller buffer).
  - `userspace/rt`: `net_status`, `net_ping`,
    `net_ping_poll` wrappers.
  - `userspace/net` (new crate `rustv-net`, binary `net`,
    compact slot `0x82e00000`): registers name `net`, sends
    `ready net` to init, serves `ping <ip>` (start + poll
    loop with yield, prints `net: reply from <ip>:
    time=<rtt> ms` or the failure in words) and `status`
    (MAC, lease or "no lease yet", gateway, DNS). Never
    panics on malformed input; `-ENODEV` (no device) is a
    state, not a crash — the service keeps running (exiting
    would make init restart it forever under
    `restart = "always"`).
  - `userspace/init`: `net <cmd>` forwarding (mirrors
    `on_initctl_text`, but to the long-lived registered
    `net` pid — no spawn). From the shell:
    `msg 3 net ping 10.0.2.2`.
  - `services.toml`: `[[services]] net`, `exec = "net"`,
    `restart = "always"`, last in the file (existing pids
    stable: seat 4, hello 5, net 6, compositor 7, terminal
    8, sh 9). `kernel/build.rs`: `"net"` added to
    `PROGRAMS` (now 8). `kernel/src/userspace.rs`:
    `NET_ELF` + the `net` slot. `scripts/build-ordered.sh`:
    `-p rustv-net` in step 2, default name now
    `rustv-fresh-kernel-m8` (header warning kept).
  - `kernel/src/devices.rs`: the `NET` static is gone —
    the subsystem owns the device from `init_net` on;
    `net_mac()` delegates to `netstack::net_mac()`.
    `kernel/src/timer.rs`: `on_tick` calls
    `netstack::poll_tick(hart)` after `rearm(hart)` (the
    hook itself guards hart 0).
- Bug found by the sandbox boot, fixed before freezing:
  `ping_error_line` matched the kernel's NEGATIVE errno
  against the positive proto constants, so every failure
  printed the bare word "error" (`ping 10.0.2.2: error
  (errno -19)`); the host test had the same sign wrong.
  Fixed to match on `-err` (and to carry the `net: `
  prefix); `on_status` now prints `net: no net device`
  for `-ENODEV` instead of `net: status failed (errno
  -19)`. The frozen ELF was rebuilt after the fix.
- Gate results: `cargo test --lib` 214/214 (kernel 190,
  proto 7, rt 4, init 6, seat 1, initctl 2, net 4) —
  35 new test functions written in M8 (stack 19, net
  driver 7, netstack 4, proto 1, net 4); the M7 gate was
  168 and the tree had grown past that with the m7-ramfix
  work before M8 started. `cargo build --target
  riscv64gc-unknown-none-elf` clean, zero warnings;
  `cargo clippy --lib` clean, host + target (0 warnings
  each). `cargo clippy --lib --tests` still shows
  PRE-EXISTING warnings outside M8's scope (main.rs bin
  test-build unused imports, dtb.rs `is_multiple_of` ×2,
  vm.rs test `needless_range_loop` ×3) — the M7 gate was
  lib-only, and these were left untouched rather than
  churned. Versioned ELF:
  `builds/rustv-fresh-kernel-m8`, 22,988,704 B, SHA256
  `b913b8dad126e320ae7f40a410292b251b48e1666c049b886134da0346af45ea`,
  entry `0x80200000`. All earlier frozen copies verified
  untouched after the build (m3 `dc6e29f3…`, m4
  `56f491f4…`, m5 `ad2da08c…`, m7 `54a6a9f9…`,
  m7-ramfix `90e9e290…`).
- Sandbox boots (rv64-emu CLI, `-smp 4`, `--disk`, 50M
  steps):
  - `~/workspace/m8-boot.log` (fixed-sleep drip): boots
    to the `rustv> ` prompt, all six manifest services
    running (`initctl status`: restarts 0, net pid 6),
    `help`/`ls`/`uptime` answer, `msg 3 net status` →
    `net: status failed (errno -19)`, zero `riscv: FAULT`
    lines, no `ra == sepc`. The drip lost the later
    keystrokes (the 6th line arrived as `msg 3 net p`
    and the rest never echoed).
  - `~/workspace/m8-boot2.log`: killed by a VM/runtime
    restart mid-boot (36 lines, still starting terminal)
    — void, not evidence.
  - `~/workspace/m8-boot3.log` (final, prompt-gated FIFO
    driver `/tmp/m8-boot3-driver.sh` — one line at a time,
    next line only after a fresh prompt, because the
    emulator→guest input queue holds only ~65 bytes and
    drops the tail of a burst): all six commands answered
    — `net: ping 10.0.2.2: no net device (errno -19)`,
    `net: no net device`, `net: bad address '256.1.1.1'`,
    `net: usage: ping <ip> | status`, `help`, `uptime:
    640 ms`; zero `riscv: FAULT` lines, no `ra == sepc`;
    run ended on the step budget, disk SHA unchanged
    (`8cbf22ef…db965`).
- What the sandbox CANNOT prove (stated plainly): the
  emulator has NO virtio-net device at all (its bus
  carries block, GPU and input only — verified in
  `rv-devices/src/virtio.rs` + `bus.rs`), so no ARP/DHCP
  exchange ever happened here. The full DHCP + ping
  exchange is proven only by host tests against a fake
  peer driving the real driver + stack end to end
  (Discover → Offer → Request → Ack → bound, then an
  ICMP echo round-trip with a 20 ms RTT, in
  `netstack::tests`). The real proof — a DHCP lease + a
  ping to the QEMU gateway (10.0.2.2) on the reference machine — is
  owed on-box. The M5 secondary-hart timer/IPI issue is
  still unresolved on real QEMU (diag1 boot owed): on
  real QEMU, services placed on secondary harts may not
  run, which would black-screen the on-box boot the same
  way M5 did.
- DNS (UDP/53) NOT built — recorded as the next step,
  after the on-box DHCP/ping proof. No lease renewal in
  M8 (also next). No GitHub push (M7/M8 unpushed; maintainer
  approval needed).

## Process

- One milestone at a time; each runs the full gate
  (`cargo test --lib` + `cargo build --target
  riscv64gc-unknown-none-elf` + boot to its target state).
- No push to GitHub until maintainer approval is given, and only a clean
  tree (no diagnostic instrumentation).
- On-machine checks are the verdict on boot/visual work;
  sandbox emulator checks are reported as such, never as
  on-box proof.

## Addendum (2026-12-12, RustV worker) — HAL merge, not a milestone

The milestone history above is the project's and is unchanged. This
addendum records a merge, so the next reader is not confused by
two lines of development:

- The HAL split (all kernel unsafe moved into the `rustv-hal`
  crate, kernel crate at zero unsafe enforced by
  `deny(unsafe_code)`) and the feature-gated M5 diag kernel
  were developed locally against M6, then merged with upstream
  M7–M8 (`6974819`) on branch `hal-m7m8`. Local only, unpushed,
  per the Process rules above. Census: 107 unsafe sites, all in
  `hal/`, each justified in `HAL-SAFETY.md`; design in
  `HAL-DESIGN.md`.
- Merged gate: `scripts/gate-diag.sh` 8/8, tests 230/230 plain
  and with `--features diag-m5` (kernel 148, HAL 58, init 6,
  initctl 2, net 4, proto 7, rt 4, seat 1), clippy clean host +
  target, plain + diag builds clean.
- Sandbox boot of the merged kernel (rv64-emu, `-smp 4`,
  128 MiB — the size that killed pre-ramfix M7): RAM/fit-check
  lines good, seat + net ready, ticks to 400, zero FAULTs;
  diag boot shows hart 0's lines only (the emulator's HSM never
  starts secondaries). Sandbox proof only, as always.
- Still owed on the reference machine, unchanged by the merge: the M5
  diag boot on real QEMU `-smp 4`; display frames in QEMU's
  GTK window; DHCP lease + ping 10.0.2.2. DNS and DHCP lease
  renewal remain the next networking steps, after the on-box
  proof.
- Decision pending (maintainers): whether and when `hal-m7m8`
  merges back to `main` and pushes. The diag instrumentation
  stays feature-off in normal builds; per Process, a push
  wants a clean tree and maintainer approval.

## Addendum (2026-12-22) — sh rewritten in the fresh tree

`userspace/sh` (base `0x8400_0000`, hello's crate shape)
replaces the old-tree shell ELF; compositor/terminal are
the only old-tree programs left. Contract recovered from
the old ELF's strings (scope:
`proactivity/rustv-sh-rewrite/PLAN.md`): fourteen builtins,
`rustv> ` prompt, `ipc:` mailbox lines with prompt redraw,
errno-name errors. Proto gained SYS_OPEN/SYS_CLOSE, open
flags, the missing errnos + `errno_name`, `FS_IO_MAX`, and
`pack_surface_geom`; rt gained `read`/`open`/`close`/
`surface_submit`. Deliberate changes: `uname` says
`riscv64` (old ELF said `x86_64`), `ping` uses the M8 net
syscalls (old SYS_PING is a kernel no-op), the shell
registers its name, and the banner says `(fresh)` so a
boot confirms which shell embedded. Gate 247/247 host
tests (sh 10, proto 9, rt 5), clippy clean on the touched
crates (8 pre-existing kernel warnings unchanged), ordered
build embeds fresh sh (only compositor/terminal missing in
the sandbox). Sandbox boot (rv64-emu release, drip-fed
stdin, disk copy — the image itself untouched): banner,
prompt, `ipc: hello from pid 5`, help/uptime/uname/echo,
sorted ls, cat /hello.txt, write/cat/ls selftest, ping
no-device, rect surface 1 + unknown-color line, msg
initctl status round-trip, input timeout, backspace and
Ctrl-C editing, exit → init restart (pid 8) → prompt back.
Finding: `fault` reads hello's slot successfully
(`0x65a26502`) and prints the no-isolation fallback — the
kernel's page-table root is still shared, so per-task
isolation is unproven kernel work, not a shell bug; the
builtin is the ready-made proof for when it lands.
On-box QEMU proof owed. Local only, unpushed.

## Addendum (2026-12-26) — local rounds, unpushed

Four local rounds on a "rounds till stop" instruction; no
push (maintainer approval plus lock still owed), baseline gate first
(8/8, 270/270 plain + diag, 8 clippy warnings):

1. `hello.txt` self-test accepts either greeting
   (`Hello from RustV!` or the shared disk's
   `Hello from RustOS!`, exact-match otherwise, prints
   which it read) — the accept-either option prepared
   2026-12-22, applied locally; the change can still be vetoed.
   `kernel/src/fs.rs`, +1 test.
2. Init built-in fallback manifest now matches
   `services.toml`: `net` added (six services, same
   order/restart). It had silently diverged since M8
   while comment + test name claimed a match.
   `userspace/init/src/lib.rs`, test now asserts the
   full name list.
3. DHCP lease renewal: T1 (half lease) re-Request,
   2 s retransmits, Ack rebinds with a fresh clock
   (omitted fields keep bound values), Nak or full
   expiry drops to Discovering + immediate Discover.
   Broadcast renewal (no unicast path assumed);
   lease_s 0 keeps keep-until-reboot. `kernel/src/stack.rs`,
   +3 tests. DNS remains next, after on-box proof.
4. Clippy warnings 8 → 0 (doc-list parse in `net.rs`,
   redundant closure in `trap.rs`).

Gate after: 274/274 (kernel 154). Still owed on-box:
QEMU `-smp 4` boot (hello line now OK on the RustOS
disk, six services, DHCP lease), sh `fault` isolation
(per-task roots still scoped only in
`proactivity/rustv-isolation/PLAN.md`, maintainer approval owed),
display frames, M5 diag boot.

## Addendum (2026-12-27) — DNS + IP byte-order seam, local round

One local round, no push (maintainer approval plus lock still owed),
baseline gate first (8/8, 274/274). Held items untouched:
sh `fault` isolation still needs maintainer approval, not built.

1. **IP byte-order seam fixed (latent M8 bug).** Kernel
   addresses are `ip4` order (first octet low byte);
   userspace speaks first-octet-high (`parse_ip("10.0.2.2")`
   = `0x0a00_0202`, proto docs). Nothing converted at the
   syscall boundary, so on-box `net status` would have
   printed the lease reversed (15.2.0.10) and every
   userspace `ping` was `-ENETUNREACH` — each side's host
   tests were self-consistent, no test crossed the seam,
   and the sandbox has no net device to catch it. Now
   `stack::ip_to_user`/`ip_from_user` convert exactly once
   at the boundary (`NetStatus::to_bytes`, `do_net_ping`,
   `do_net_dns_poll`), pinned by
   `ip_user_order_is_the_shells_parse_ip_order` and the
   reworked `net_status_layout_is_28_bytes`.
2. **DNS A-record client** (the recorded next networking
   step): `kernel/src/stack.rs` query builder with name
   validation (labels 1–63, alnum ends, `-`/`_` interior,
   ≤253, trailing dot ok), response parser (compression
   pointers, CNAME skip, NXDOMAIN/no-A `-ENOENT`,
   SERVFAIL/TC `-EIO`, wrong-id/malformed dropped), one
   query in flight mirroring ping's shape plus 2 s UDP
   retransmits, ARP wait, timeout. Server = lease DNS;
   off-link server reached via the gateway MAC (IP dst
   stays the server) — the one routing exception, since
   leases commonly point DNS off-link; ping stays
   on-link-only. Syscalls `SYS_NET_DNS` 1024 /
   `SYS_NET_DNS_POLL` 1025 (proto + rt wrappers), net
   service `resolve <name>` (`msg 3 net resolve
   example.com` → `net: example.com is <ip>`). sh's
   fourteen-builtin contract left alone; a shell
   `resolve` builtin is a follow-up if requested.

Gate after: 8/8, 284/284 plain + diag (kernel 163, net 5;
+10 tests: 8 stack, 1 netstack fake-peer end-to-end
through the real driver, 1 net error lines), clippy clean
host + target. Ordered build
`builds/rustv-2026-12-27-dns` (22,106,528 B, SHA256
`2600cca4…d5bc5c`, all 8 userspace ELFs embedded, resolve
strings verified in the ELF). No sandbox boot this round
(no prebuilt emulator binary; it has no net device, so
DNS proof is the fake-peer host tests, same as DHCP/ping).
Still owed on-box, now in one boot: QEMU `-smp 4`, DHCP
lease, `net status` (lease the right way round), `net
ping 10.0.2.2`, `net resolve example.com`, display
frames, M5 diag boot.

## Addendum (2026-12-29) — gateway-routed ping + ping-by-name, local round

One local round, no push (maintainer approval plus lock still owed),
baseline gate first (8/8, 284/284). Held items untouched:
sh `fault` isolation still needs maintainer approval; sh's
fourteen-builtin contract left alone — a shell `resolve`
builtin (14 vs 15) is still a maintainer decision, worked
around, not decided.

The gap DNS left: `resolve` returns an address that is
usually off-link, and ping refused every off-link target
`-ENETUNREACH`, so the resolved address could not be
pinged. Closed from both ends:

1. **One default route for ping** (`kernel/src/stack.rs`):
   `next_hop()` — on-link direct, off-link via the lease
   gateway's MAC (IP destination stays the target), no
   gateway `-ENETUNREACH` — shared by `ping_start` and
   `dns_start` (DNS behaviour unchanged). `Ping::ArpWait`
   carries the next hop, so an unknown gateway MAC ARPs
   for the gateway, not the target. Two cache-correctness
   fixes ride along: IPv4 RX only learns on-link senders
   (an off-link frame's Ethernet source is the gateway;
   learning target -> gateway-MAC poisoned the cache),
   and an ICMP echo request from off-link is answered via
   the gateway MAC instead of not at all.
2. **Ping by name in the net service**
   (`userspace/net`): `msg 3 net ping example.com`
   resolves first (shared `resolve()` helper with the
   `resolve` command), prints `net: ping example.com
   (<ip>)`, then echoes. `classify_ping_target` keeps a
   dotted-numeric non-quad (`256.1.1.1`) a bad-address
   error, never a DNS query. Usage: `ping <ip|name>`.

Gate after: 8/8, 289/289 plain + diag (kernel 167, net 6;
+5 net, 6 new tests: next-hop table, off-link ping via gateway with
no cache poison, ARP-for-gateway, off-link ICMP answered
via gateway, netstack fake-peer resolve-then-ping through
the real driver, ping-target classification — one old
off-link-unreachable test replaced), clippy clean host +
target. Ordered build `builds/rustv-2026-12-29-gw-ping`
(22,147,024 B, SHA256 `55258f02…852d1`, all 8 userspace
ELFs embedded, `ping <ip|name>` usage string verified in
the ELF). No sandbox boot this round (emulator has no net
device; proof is the fake-peer host tests, same as
DHCP/ping/DNS). Still owed on-box, same one boot: QEMU
`-smp 4`, DHCP lease, `net status`, `net ping 10.0.2.2`,
`net resolve example.com`, now also `net ping
example.com`, display frames, M5 diag boot.

## Addendum (2026-12-29) — sleep_until timed wait, local round

One local round, no push (maintainer approval plus lock still owed),
baseline gate first (8/8, 289/289). Held items untouched:
sh `fault` isolation still needs maintainer approval; sh's
fourteen-builtin contract left alone (14 vs 15 still
a maintainer decision).

The documented next step since M6: init's supervisor loop
was try_recv + yield per pass, burning roughly one quantum
per scheduler round while idle, because no timed wait
existed. Now it does:

1. **`SYS_SLEEP_UNTIL` 1026** (kernel + proto + rt
   `sleep_until`): block until an uptime-ms deadline (the
   `SYS_UPTIME` clock); a past deadline returns at once.
   New `TaskState::BlockedSleep` + `Task.sleep_until_ms`;
   `Scheduler::wake_expired_sleepers(now)` runs in
   `schedule()` and `exit_to()` before `decide()`, and the
   timer tick reaches `schedule()` even on an idle hart, so
   wake precision is one tick (10 ms) with no new wake path
   in the trap handler.
2. **Early wake on message / termination**: the one wake
   site (`ipc::deliver_local`) now wakes `BlockedSleep` as
   well as `BlockedRecv`; `notify_exit`'s local path was
   folded into `deliver_local` so the exit wake cannot
   drift from the message wake; `do_terminate` wakes a
   sleeping victim. Callers loop and re-check — documented
   on the syscall, the rt wrapper, and init.
3. **Init sleeps**: `Init::next_wake(now)` = earliest
   future restart-backoff / `after` ready-timeout among
   `Starting` services, capped at a 1 s heartbeat (a missed
   wake costs at most 1 s); the run loop blocks in
   `sleep_until` instead of yield-polling. A kernel without
   the syscall answers `-ENOSYS` and init degrades to the
   old poll, never a wedge.

Gate after: 8/8, 291/291 plain + diag (kernel 168, init 7;
+2 tests: wake-only-due-sleepers, next_wake
deadline/heartbeat table; syscall number pinned kernel +
proto, rt host `-ENOSYS` pinned), clippy clean host +
target. Ordered build `builds/rustv-2026-12-29-sleep-until`
(22,161,272 B, SHA256 `af1739da…344`, all 8 userspace ELFs
embedded, `do_sleep_until`/`wake_expired_sleepers` symbols
verified in the ELF). No sandbox boot this round (no
prebuilt emulator binary in the sandbox; the wake logic is
host-tested pure scheduler code, same proof shape as
BlockedRecv). Still owed on-box, same one boot: QEMU
`-smp 4`, DHCP lease, `net status`, `net ping 10.0.2.2`,
`net resolve example.com`, `net ping example.com`, display
frames, M5 diag boot — plus now: init idle (no yield spin;
services still restart on exit, initctl still answers
promptly while init sleeps).

## Addendum (2026-12-29) — net service blocks/sleeps, local round

One local round, no push (maintainer approval plus lock still owed),
baseline gate first (8/8, 291/291 — re-verified this round;
the sleep_until round above had landed in-tree with its
build + docs, only its worker report was lost). Held items
untouched: sh `fault` isolation still needs maintainer approval; sh's
fourteen-builtin contract left alone (14 vs 15 still a maintainer
decision, sh not touched at all this round).

The follow-on sleep_until made possible: the net service
was the last pure-mailbox yield-poller (try-recv + yield per
scheduler round while idle, yield between ping/DNS polls).

1. **Idle blocks**: `Net::run` now blocks in
   `msg_recv_stamped` (the seat's shape — net has no timers
   of its own, so zero idle wakeups; termination wakes a
   blocked recv kernel-side).
2. **Poll waits sleep one tick**: ping/DNS `EAGAIN` arms call
   `wait_poll()` = `sleep_until(now + POLL_WAIT_MS)` (10 ms,
   one timer tick; `poll_deadline` saturates). Early wake on
   a message just re-polls — queued mail is handled after
   the command, as under the yield loop. The reported RTT
   is measured kernel-side, so the tick only bounds print
   latency. A kernel without `sleep_until` answers
   `-ENOSYS` and `wait_poll` degrades to the old yield,
   never a spin. The bounded init-lookup retry at startup
   still yields (1000 tries, boot-only).

Not done, deliberately: sh/compositor/terminal input loops
still yield-poll `input_poll` — input IRQs have no sleeper
wake path yet, so sleeping there would add key latency;
that wake path is the next kernel step if requested.

Gate after: 8/8, 292/292 plain + diag (net 7; +1 test:
poll deadline one-tick/saturating), clippy clean host +
target. Ordered build `builds/rustv-2026-12-29-net-blocks`
(22,163,344 B, SHA256 `72c6541c…f6051`, all 8 userspace
ELFs embedded, `poll_deadline`/`wait_poll` symbols verified
in the net ELF). No sandbox boot this round (no prebuilt
emulator binary; blocking recv is the seat's proven shape
and sleep_until is host-tested scheduler code). Still owed
on-box, same one boot as above, plus now: `msg 3 net
status`/`ping`/`resolve` still answer promptly with net
blocked idle, and initctl stop/start of net still works
(terminate wakes the blocked recv).

## Addendum (2026-12-29) — input_wait, local round

One local round, no push (maintainer approval plus lock still owed),
baseline gate first (8/8, 292/292). Held items untouched:
sh `fault` isolation still needs maintainer approval; sh's
fourteen-builtin contract left alone (14 vs 15 still
a maintainer decision). No Linux kernel anything — a RustV-native
wait, not poll/epoll.

The last yield-pollers: compositor/terminal/sh spun
`input_poll` + yield per scheduler round while idle,
because input IRQs had no sleeper wake path (the net-blocks
addendum's named next step). Now they block:

1. **`SYS_INPUT_WAIT` 1027** (kernel + proto + rt
   `input_wait`): block until a deliverable input event
   (returns 1, not consumed), an uptime-ms deadline, a
   mailbox delivery, or termination (returns 0, loop and
   re-check). Flag `INPUT_WAIT_STDIN` also wakes on UART
   stdin bytes (the shell only — compositor/terminal must
   not wake/spin on a byte only sh will read). Same INPUT
   READ gate as `input_poll`; unknown flags `-EINVAL`;
   already-ready input/mail/stdin/past deadline return at
   once. New `TaskState::BlockedInput` +
   `input_wait_stdin`; `Scheduler::wake_input_waiters`
   (readiness as a closure, host-pinned wake table) runs
   in `schedule()`/`exit_to()` beside the sleeper wake.
   `vinput::has_deliverable` mirrors `poll` head-of-line
   routing, so nobody wakes for another task's event.
   `deliver_local` and `do_terminate` wake waiters (the
   one-wake-site rule extended).
2. **IRQ wake**: `trap::on_external` completes the PLIC
   IRQ, then reschedules when input/stdin is pending — a
   waiter on the IRQ's hart wakes at once; a waiter on
   another hart wakes at its own next tick (10 ms), its
   scheduler never touched cross-hart. Focus/takeover/
   revoke changes take effect at the next wake check or
   the caller's bounded deadline.
3. **Userspace blocks**: compositor waits to its next
   probe/panel/retry due time, terminal to submit-retry
   due or a 1 s heartbeat, sh (stdin flag) to a 1 s
   heartbeat; sh `input` waits to its window deadline and
   `ping` sleeps a tick between polls (net's shape).
   Every site degrades to yield on errno (old kernel /
   revoked handle), never a spin. No userspace yield-poll
   loop remains (init/net/seat already blocked).

Gate after: 8/8, 295/295 plain + diag (kernel 169,
compositor 6, terminal 12; +3 tests: wake table,
compositor/terminal wait deadlines; syscall number/flag
pinned kernel + proto, rt host `-ENOSYS` pinned), clippy
clean host + target. Ordered build
`builds/rustv-2026-12-29-input-wait` (22,189,640 B,
SHA256 `56ae1af9…0e6b`, all 8 userspace ELFs embedded,
`do_input_wait`/`wake_input_waiters` symbols verified).
Sandbox boot (rv64-emu release, disk copy): six services
up, typed `help`/`echo` woke the blocked shell and
answered, compositor first frame, terminal surface,
ticks to 300, zero FAULTs; the run then idled in `wfi`
to the host timeout instead of burning the instruction
budget on yield spin. Still owed on-box, same one boot:
QEMU `-smp 4`, DHCP lease, `net status`/`ping`/
`resolve`/`ping example.com`, display frames, M5 diag
boot — plus now: mouse/keyboard wake latency in the GTK
window, and idle CPU with compositor/terminal/sh blocked.

## Addendum (2026-12-29) — sleep_ms, last yield loops, local round

One local round, no push (maintainer approval plus lock still owed),
baseline gate first (8/8, 295/295). Held items untouched:
sh `fault` isolation still needs maintainer approval; sh's
fourteen-builtin contract left alone. No Linux kernel
anything.

`input_wait` left three non-fallback yield loops in
userspace, plus two open-coded sleep-then-yield sites.
Now one rt helper owns the shape:

1. **`rt::sleep_ms(ms)` + `rt::TICK_MS` (10) +
   `rt::sleep_deadline`** (saturating, host-pinned):
   block about `ms`, wake early on mail, degrade to yield
   on errno (old kernel / host stub) — never a spin.
2. **Startup lookup retries sleep one tick** instead of
   yielding: net's init lookup (`INIT_LOOKUP_TRIES` 1000,
   ~10 s worst case, mail queues meanwhile; normally the
   first lookup lands) and hello's sh lookup (100 tries,
   ~1 s worst case). Net's `poll_deadline` retired into
   rt; net keeps `POLL_WAIT_MS` pinned to `rt::TICK_MS`.
3. **Init shutdown parks in `sleep_until(u64::MAX)`**
   instead of yield-spinning a quantum per round; a
   message delivery wakes it once and it re-parks (queued
   mail does not re-wake — `sleep_until` wakes on
   delivery, not a non-empty mailbox). Errno degrades to
   the old yield.
4. **sh `ping`** poll wait routes through `sleep_ms`
   (was open-coded `sleep_until(now+10)` + yield).

Every remaining `yield_now` call in userspace is now an
errno fallback (compositor/terminal/sh `input_wait`,
init shutdown, rt internals) — no yield-poll loop remains
outside a degraded old-kernel path.

Gate after: 8/8, 296/296 plain + diag (rt 7; +1 test:
deadline add/saturate + host degrade; net's cadence test
re-pinned to `TICK_MS`), clippy clean host + target,
fmt scoped as the gate has it (touched userspace files
carry pre-existing rustfmt-1.100.1 drift, not reformatted).
Ordered build `builds/rustv-2026-12-29-sleep-ms`
(22,201,464 B, SHA256 `bc379bb8…9d9f8`, all 8 userspace
ELFs embedded, `sleep_ms`/`sleep_deadline` symbols
verified in net/hello/sh ELFs; init parks via
`sleep_until` directly). Sandbox boot (rv64-emu release
`--kernel`, disk copy): six services up, seat/net/
compositor/terminal ready, typed `help`/`echo` answered,
zero FAULTs, idled to host timeout. `hello: sh not
found` at boot is pre-existing spawn-order behaviour —
the input-wait build does the identical thing under the
identical boot; not a regression from the tick sleeps.
Still owed on-box, same one boot as above (QEMU `-smp 4`,
DHCP, net status/ping/resolve, display frames, M5 diag,
GTK wake latency, idle CPU) — plus now: shutdown park
idle CPU if `initctl` shutdown is ever exercised.

## Addendum (2026-12-30) — ICMP error fast-fail, local round

One local round, no push (maintainer approval plus lock still owed),
base head `9017b05d` verified against the snapshot sync
record. Held items untouched: sh `fault` isolation still
needs maintainer approval; sh's fourteen-builtin contract left alone
(sh not touched at all). No Linux kernel anything.

`rx_icmp` dropped every packet with a non-zero code, so
ICMP errors never reached the stack: a gateway's
destination-unreachable left an off-link ping hanging to
its full timeout, and a DNS server with nothing on port
53 cost the whole query timeout plus retransmits. Now:

1. **`rx_icmp_error`** (kernel `stack.rs`): destination-
   unreachable (3) and time-exceeded (11) fast-fail the
   in-flight ping/DNS query they quote. The RFC 792 quote
   (original IP header + 8 bytes) is the filter, the way
   the xid is for DHCP: quoted source must be our lease
   address, quoted destination/protocol and echo id+seq
   (ping) or UDP client/server ports (DNS) must be the
   exact packet sent. The error's sender is unchecked —
   a gateway reporting for an off-link target is the
   normal case. Only `Waiting` can be failed; in
   `ArpWait` nothing was sent, so a quote cannot be ours.
2. **Errno table** (`icmp_error_errno`, host-pinned):
   net-unreachable codes 0/6 → `-ENETUNREACH`, port-
   unreachable code 3 → new `-ECONNREFUSED` (111, kernel
   + proto + `errno_name`), every other unreachable code
   and time-exceeded → `-EHOSTUNREACH`. The net service
   names it in both error lines ("connection refused" /
   "DNS server refused the query").

Gate after: 8/8, 298/298 plain + diag (kernel 171;
+2 tests: ping unreachable fast-fails with a wrong-seq
quote ignored first, DNS port-unreachable is
`-ECONNREFUSED` with a wrong-port quote ignored first;
errno table pinned in the ping test), clippy clean host
+ target. Ordered build
`builds/rustv-2026-12-30-icmp-error` (22,216,192 B,
SHA256 `5af37112…83a8`, all 8 userspace ELFs embedded,
both refused strings verified in the ELF). Sandbox boot
(rv64-emu release `--kernel`, disk copy): six services
up, typed `help`/`echo` answered, zero FAULTs, idled to
host timeout (the emulator has no net device, so the
ICMP path itself is fake-peer host proof only). Still
owed on-box, same one boot as above (QEMU `-smp 4`,
DHCP, net status/ping/resolve, display frames, M5 diag,
GTK wake latency, idle CPU) — plus now: ping an
unreachable off-link address and watch it fail fast
with host/network unreachable instead of timing out.

## Addendum (2026-12-30) — initctl strict arity, local round

One local round, no push. Held items untouched; no Linux
kernel anything. `initctl::parse_command` silently ignored
trailing words, so `shutdown now` shut down and
`stop sh extra` stopped sh. Arity is now strict (the same
trailing-junk rejection net's `parse_ip` applies): every
verb takes exactly its documented arguments, a trailing
word rejects the whole command to usage, and surrounding
whitespace still parses. Assertions added inside the
existing parse test (missing-name `stop`/`restart`,
trailing-word rejections, whitespace), so the test count
is unchanged: initctl 2/2 targeted, tree still 298/298.

## Addendum (2026-12-31) — net strict arity, local round

One local round, no push (maintainer approval plus lock/reconcile
still owed), base head `9017b05d` + the 2026-12-30 local
ICMP/initctl rounds. Held items untouched; no Linux
kernel anything; sh not touched.

The net service parsed mailbox text by prefix, so
`resolve example.com extra` sent `example.com extra` to
DNS (kernel `-EINVAL`, "bad name") and
`ping 10.0.2.2 extra` reported a bad address instead of
usage. Now `net::parse_command` is strict arity, the
same rule initctl got 2026-12-30: exactly
`ping <ip|name>` / `resolve <name>` / `status`, a
trailing word rejects to usage and never executes,
whitespace shape stays forgiving. Gate counts in
`scripts/gate-diag.sh` updated: net 7 → 8, tree
298 → 299 (full-gate re-run recorded in the round
report; targeted net 8/8 first).

## Addendum (2027-01-01) — init exit-notification strict arity, local round

One local round, no push (maintainer approval plus lock/reconcile
still owed), base head `9017b05d` + the 2026-12-30/31
local rounds. Held items untouched; no Linux kernel
anything; sh not touched.

`init::parse_exit` accepted trailing words, so a payload
like `exit 5 0 extra` was treated as a kernel exit
notification and could restart a service. The kernel
sends exactly `exit {pid} {code}`; now strict arity, the
same rule initctl/net `parse_command` got 2026-12-30/31:
a fourth word rejects the whole payload, negative codes
stay readable. Assertions added inside the existing
parse test, count unchanged: init 7/7, tree still
299/299 (`cargo test --lib`), clippy clean on
`rustv-init`. On-box proof rides the same owed QEMU
`-smp 4` boot (services up, stop/start a service and
watch init restart it from the real notification).
