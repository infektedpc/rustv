# RustV

A pure Rust RISC-V 64 kernel, written from scratch.

Licence: GPL-3.0-or-later (see [Licence](#licence)).

## Overview

A from-scratch rewrite of the RustV kernel. The forked tree
(`~/workspace/rustv/`, 35 repos, RustOS round-11 gate tree) grew a
null-trap / corrupted-`ra` fault in its switch/trap/yield design
that survived 14 diag rounds; a fresh kernel was chosen with the
fault's lessons baked in as design rules from day one. The old
tree stays intact and bootable — nothing here touches it.

RustV is deliberately not a Linux-compatible system: no Linux
kernel code, interfaces, or userspace conventions are used
anywhere in the tree.

## Features

- Hardware abstraction layer (`hal/`) holding every `unsafe`
  site in the kernel behind safe APIs; the kernel crate is
  zero-`unsafe`, enforced by `deny(unsafe_code)`.
- SMP bring-up, per-hart scheduling, Sv39 virtual memory, and
  a manifest-driven init (PID 1) that supervises services in
  dependency order.
- A shell with fourteen builtins, a compositor with
  z-ordered client surfaces and a task panel, and a terminal
  with scrollback that embeds the shell in-process.
- Kernel-side networking: Ethernet, ARP, DHCP with renewal,
  ICMP echo with error fast-fail, and DNS resolution, driven
  by a `net` service.
- Blocking input (`input_wait`) and sleep primitives, so
  idle services block instead of polling.

## Status

M1 status: **boot-proven on a real QEMU installation** (three lines,
2026-12-08). M2 status: **boots under the emulator with heap +
Sv39 + timer + PLIC + secondary-hart bring-up; 22,300 ticks,
zero faults** (see "Boot check" below). Per-hart stacks from
M2; scheduling stays single-hart until M3. M3 status: **prompt
+ `help` + hello exit, zero faults** (sandbox; on-box: 10,900
ticks, zero faults, `-smp 4`). M4 status: **supervising 4
services, shell answers, disk self-test OK, zero faults**
(sandbox; on-box with disk still owed). M5 status: **same M4
state, 125/125 tests, clippy-clean, zero faults** (sandbox;
the `-smp 4` spread + cross-hart IPC proof is owed on-box —
the emulator's HSM does not start secondaries). M6 status:
**manifest-driven init + initctl + seat, 161/161 tests**
(sandbox; on-box check owed). M7 status: **display surface
pipeline — blit cap derived from the reported display size,
terminal relay pinned, first frame on a fresh boot; 168/168
tests, zero faults** (sandbox; booted on risky/rv64-emu, but
the emulator has no display, so no frame was ever seen on a
screen — frames in QEMU's GTK window are owed on-box, see
PLAN.md M7). M8 status: **networking,
first slice — Ethernet + ARP + DHCP + ICMP echo, kernel-side
stack, `net` service (`ping <ip>` / `status`); 214/214 tests,
zero faults** (sandbox; the emulator has no virtio-net
device, so no real DHCP/ping exchange happened here — the
lease + ping to the QEMU gateway 10.0.2.2 is owed on-box;
DNS is next, not built yet). HAL status: **all kernel unsafe
moved into the `rustv-hal` crate (`hal/`); kernel crate at
zero unsafe, enforced by `deny(unsafe_code)`; merged with
M7–M8 on branch `hal-m7m8` (local, unpushed), 230/230 tests,
booted in the sandbox emulator** (see `HAL-SAFETY.md` for the
census; on-box proofs below still owed).

### Known open items

- **M5 secondary-hart timer/IPI issue (unresolved on real QEMU):** under `-smp 4` on QEMU on the reference machine the display goes black and sh/hello/compositor never run — secondary harts appear never to take a timer or IPI trap, so their schedulers never run. A diag kernel now exists in this repo, feature-gated (`kernel/src/diag.rs`, `--features diag-m5` on `rustv-fresh-kernel`): it prints per-hart `sip`/`sie`/`sstatus`/`stvec`/`sscratch`/`time`/`deadline`/`ticks` at `secondary-armed`, on each hart's first tick, and a tick summary from hart 0 at tick 100, to pin down whether it is `stvec`, `sie`/`sstatus`, or the timer programming. It does NOT read `stimecmp` directly (Sstc may not be implemented — reading it would fault); the SBI-programmed deadline is the proxy. That on-box diag boot is still owed — see `DIAG-M5.md` for the exact QEMU command. The diag code is temporary (design rule 4) and off by default; it survived the HAL merge (branch `hal-m7m8`), and a sandbox diag boot of the merged kernel shows hart 0's lines only, because the emulator never starts secondaries.
- **On-box checks owed (merged tree):** boot on real QEMU with disk, `-smp 4` — manifest services up, typed `help`/`ls`, `initctl status`/`stop`. Every gate so far passes in the sandbox only; the emulator's HSM never starts secondaries, so secondary-hart behaviour is unproven anywhere except host tests.
- **Display frames owed on-box:** M7's pipeline is proven by host tests against the simulated GPU and by sandbox boots, but the emulator has no display — nobody has seen a frame yet. Frames + terminal text in QEMU's GTK window on the reference machine are the proof (PLAN.md M7: "do not claim the display is proven until the on-machine boot says so").
- **M8 on-box check owed:** DHCP lease + ping to the QEMU gateway (10.0.2.2) on real QEMU with disk, `-smp 4` — `msg 3 net status` should show the lease, `msg 3 net ping 10.0.2.2` should print a round-trip time. The sandbox emulator has no virtio-net device, so the exchange is proven only by host tests against a fake peer. The M5 secondary-hart timer/IPI issue is still unresolved (diag1 boot owed) and could black-screen the on-box boot the same way M5 did. DNS A-record resolution was built locally 2026-12-27 (`msg 3 net resolve <name>`, host-tested against a fake peer; see PLAN.md addendum) — its on-box proof rides the same boot: `msg 3 net resolve example.com` should print an address. That round also fixed the kernel/userspace IP byte-order seam, without which status printed the lease reversed and ping was always ENETUNREACH. 2026-12-29: ping routes off-link via the lease gateway (the one default route, same as DNS), and the net service pings by name (`msg 3 net ping example.com` resolves first) — sh's fourteen builtins untouched, a shell `resolve` builtin remains a maintainer decision. On-box proof rides the same boot: `msg 3 net ping example.com` should print the resolved address and a round-trip. 2026-12-29: `input_wait` (1027) blocks compositor/terminal/sh instead of yield-polling input — sandbox-boot proven (typed help/echo, first frame, zero faults); GTK mouse/key wake latency + idle CPU ride the same on-box boot. 2026-12-30: ICMP destination-unreachable/time-exceeded fast-fails an in-flight ping/DNS query (quoted-packet match; port-unreachable is the new `-ECONNREFUSED`) instead of hanging to the full timeout — fake-peer host proof, on-box check is pinging an unreachable off-link address on the same boot.
- **M6 frozen ELF lost (2026-12-09):** M7's first `scripts/build-ordered.sh` run used the script's stale default name and overwrote `builds/rustv-fresh-kernel-m6` with the M7 binary; the mislabelled file was deleted. The M6 binary is gone from the workspace — its source is on GitHub at head `1eb27a63` and M7 supersedes it. The script default is now m8.

## Usage / quick start

### Build

```sh
cargo build --target riscv64gc-unknown-none-elf
# ELF: target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel
# Entry: 0x80200000 (verified with llvm-readobj)
```

### Run

On the reference machine (QEMU installed):

```sh
qemu-system-riscv64 -machine virt -smp 4 -m 512M -display gtk -serial stdio -bios default -kernel target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel
```

Exit QEMU with Ctrl-A, release, then X. Or just run `./run-qemu.sh`
(it picks QEMU when present).

In this sandbox (no QEMU) `run-qemu.sh` falls back to the
rv64-emu CLI in `--kernel` mode (OpenSBI-style S-mode handoff +
DTB, UART to stdout):

```sh
~/workspace/rv64-emu/target/debug/rv64-emu --kernel target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel --smp 4 --max-instructions 50000000
```

### Boot check (M2, observed in the sandbox, rv64-emu CLI)

```
RustV kernel: booting
riscv: hart 0, dtb at 0x87f00000
rustv: riscv64 hello — serial console live
heap: self-test ok (16 MiB, 16777216 bytes free)
riscv: satp live (Sv39, root 0x80209)
smp: 1 harts up
riscv: plic irq 10 (uart0) enabled
riscv: timer sbi-time (timebase 10000000 Hz)
riscv: interrupts on; timer live
riscv: hart 0 uptime 100 ticks (1000 ms)
riscv: hart 0 uptime 200 ticks (2000 ms)
... (every 100 ticks, zero faults) ...
riscv: hart 0 uptime 22300 ticks (223000 ms)
```

22,300 ticks in one run (emulator step budget exhausted at
10M instructions — the kernel parks in `wfi` between ticks, so
the instruction count stays small while time advances). The
trap entry/exit + re-arm path ran 22,300 times with no fault.
**On-box check owed:** the emulator's HSM does not start
secondaries (`smp: 1 harts up` in the sandbox), so the `-smp 4`
hello lines + `smp: 4 harts up` need a real QEMU installation. (The
em-dash in the hello line shows as `���` in the sandbox
capture — a terminal-encoding artifact; it printed correctly
on QEMU on the reference machine in M1.)

## Architecture

```
rustv-fresh/
  Cargo.toml            workspace (hal, kernel, userspace/*)
  .cargo/config.toml    riscv64 target rustflags (panic=abort)
  hal/                  rustv-hal: every unsafe site in the kernel,
                        behind safe APIs (see HAL-DESIGN.md,
                        HAL-SAFETY.md for the census)
    src/                cell, context, csr, dtb, heap, mmio, plic,
                        sbi, task, trap, uart, user, virtio, vm
  kernel/
    Cargo.toml          rustv-fresh-kernel (lib + bin; deny(unsafe_code))
    build.rs            embeds the prebuilt userspace ELFs
    linker.ld           .text at 0x80200000, per-hart stacks (8 x 16 KiB), 16 MiB heap
    src/
      lib.rs            kernel_main, secondary_main, print!/println!, park
      main.rs           _start (BSS clear, double-boot guard, hart election, calls kernel_main)
      start.rs          _start assembly (the scoped unsafe_code allow)
      smp.rs            per-hart stacks, HARTS_UP mask, bring_up via SBI HSM
      timer.rs          10 ms tick (10 MHz timebase), drift-free re-arm, net poll hook
      trap.rs           trap dispatch + scheduler glue (entry asm lives in hal)
      stack.rs          Ethernet/ARP/DHCP/ICMP codecs + state machines (M8)
      netstack.rs       net subsystem: device + stack behind one lock (M8)
      net.rs            virtio-net driver: transmit / poll_rx (M8)
      diag.rs           M5 secondary-hart diagnostics (feature diag-m5, off by default)
      ...               blk, devices, elf, fs, gpu, handles, input, ipc,
                        names, partition, rustfs, surfaces, syscall,
                        tasks, userspace, vinput
  userspace/            proto, rt, init, seat, initctl, net, hello, sh
  run-qemu.sh           build + boot (QEMU on the reference machine, rv64-emu in the sandbox)
  PLAN.md               milestone roadmap M1–M8
  HAL-DESIGN.md         HAL split design + trust boundary
  HAL-SAFETY.md         unsafe census (107 sites, all in hal/)
  DIAG-M5.md            M5 diag kernel: build, run, how to read it
```

The UI link: the seat service grants the GPU to the
compositor and input to the terminal and shell; the terminal
renders the shell's output into a surface; the compositor
composes client surfaces, the task panel, and the pointer
into the frame it presents. Kernel surfaces, focus, and the
task list (`kernel/src/surfaces.rs`) are the contract between
those programs.

### Shell

`userspace/sh` is the fresh-tree shell (rewritten 2026-12-22
from the old ELF's recovered contract). All shell output
goes through a sink seam (`rustv_sh::Sink`): fd 1 for the
UART shell, the terminal's cell grid when the terminal
embeds the shell in-process. Prompt `rustv> `, banner
`rustv shell (fresh) …` so a boot can confirm the fresh
shell shadowed any old-tree ELF in the embed lookup.
Builtins: help, echo, uptime, uname (`riscv64` — the old
ELF's `x86_64` was a bug), clear, exit, msg, ls, cat,
write, ping (M8 net syscalls), input, rect (static 256 KiB
pixel buffer — a full surface does not fit the 64 KiB user
heap), fault. The main loop polls stdin + mailbox and
yields; async `ipc:` lines redraw the prompt and the
half-typed line. Sandbox boot proof (rv64-emu release,
drip-fed stdin, disk copy): banner/prompt, `ipc: hello
from pid 5`, help/uptime/uname/echo, sorted `ls`,
`cat /hello.txt`, `write`+`cat`+`ls` selftest round-trip,
`ping` → `ping: no network device`, `rect` → surface 1,
`msg 3 initctl status` round-trip, `input` timeout,
backspace/Ctrl-C editing, `exit` → init restart → prompt
back. One finding: `fault` does **not** fault today — the
kernel still runs one shared page-table root, so reading
hello's slot succeeds and the shell prints the
`no fault (shared table, no isolation)` fallback. Per-task
page tables are the kernel work that makes `fault` kill
only the shell; the builtin is already the proof harness
for it. On-box QEMU proof is still owed, as with every
sandbox boot.

### Compositor

`userspace/compositor` + shared `userspace/fb` are the
fresh-tree compositor (rewritten 2026-12-22): fb takeover
with stay-alive retry (no exit/restart loop when
display-less), 1024x768 staging, client surfaces drawn
z-ordered, task panel (scale-2 bold text, focused task
green + `*`), mouse pointer, click-to-focus. Frame is
recomposed/blitted only on change. Sandbox QEMU proof
(headless virtio-gpu, screendump): panel lists
init/seat/net/compositor/sh, sh `rect` surface drawn at
exact geometry, pointer visible; first frame ~420 ms.
On-box GTK proof still owed — nobody has seen it on a
real screen yet.

### Terminal

`userspace/terminal` embeds the shell in-process on a
32×16 cell grid (256×256 surface at (640, 60), z 2).
Scrollback (2026-12-23): rows scrolling off the grid are
kept (128-row ring); PgUp/PgDn page through them — so
`help`'s head is reachable — typing snaps back to the
live bottom, output while paged back keeps the view
anchored, and `clear` purges scrollback with the grid.
Host-tested end to end (keyboard events in, shell output
on screen); on-box GTK proof still owed with the
compositor's.

## Development

### Gate (every milestone, full gate, not just changed code)

```sh
scripts/gate-diag.sh        # fmt, tests plain + diag, clippy host +
                            # target, plain + diag builds (299/299)
./run-qemu.sh               # boot to the milestone's target state
```

`cargo test` (bare) does not work for the binary target: the bin
is `#![no_main]` and its `_start` is RISC-V asm, so the host test
build cannot link it. The gate is `cargo test --lib` — all
testable code lives in the library, by design.

### Design rules (from the 14 diag rounds — see PLAN.md)

1. Interrupts stay DISABLED through the entire yield/switch/unwind
   path. SIE only at the final `sret` into userspace, or when the
   kernel explicitly idles waiting for an interrupt.
2. No re-entrant trap-frame overwrite: one trap frame per trap on
   the kernel stack (M3), never a flat per-task frame a nested trap
   can overwrite.
3. Context switch is minimal, explicit, and asserted (M3).
4. No diagnostic check macros in the hot path. Clean code first.
5. Hart bring-up in M2, per-hart scheduling from M3. (The maintainer's
   rescope, 2026-12-08.)
6. Every milestone runs the full gate.

### Notes

- UART: 16550 at `0x10000000`, divisor 2 for 115200 baud at the
  QEMU `virt` 3.6864 MHz clock. The driver programs the divisor
  explicitly (the old tree relied on OpenSBI's setup); the
  divisor math is unit-tested.
- The double-boot guard from the old tree's round 11 is kept:
  `_start` does an `amoswap` test-and-set on `BOOT_STARTED` (in
  `.data`, never `.bss`) and parks any second entry in `wfi`.
- **Cargo does not track `linker.ld` by itself**: `kernel/build.rs`
  declares it `rerun-if-changed`, so editing it does rebuild now.
  M1 bit us on this once, before the declaration existed. The same
  script declares every userspace-ELF candidate path, so a program
  that appears after a build that missed it retriggers the embed
  instead of leaving a stale empty ELF in the kernel.
- Linux material stays OUT of RustV entirely (no rustix/nix,
  signalfd/epoll, /proc, DRM ioctls, evdev, musl binaries, or
  Linux boot commands). The init/syscall/IPC design follows
  `~/workspace/rustv/rustv-init/DESIGN.md` (R1–R4) from M3 on.

## Documentation

- [PLAN.md](PLAN.md) — milestone roadmap M1–M8 and round
  addenda.
- [HAL-DESIGN.md](HAL-DESIGN.md) — HAL split design and trust
  boundary.
- [HAL-SAFETY.md](HAL-SAFETY.md) — unsafe census (107 sites,
  all in `hal/`).
- [DIAG-M5.md](DIAG-M5.md) — M5 diagnostic kernel: build,
  run, and how to read it.
- [docs/STYLE.md](docs/STYLE.md) — the family style guide
  this project follows, with RustV deviations recorded.

## Licence

SPDX-License-Identifier: GPL-3.0-or-later. See
[LICENSE](LICENSE) for the full text.
