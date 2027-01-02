# M5 secondary-hart timer/IPI — diag work (2026-12-09, RustV worker)

Status: **diag kernel built in-repo, host gate green, on-box QEMU boot still owed.**
No push to GitHub.

## Merged-tree note (2026-12-12)

The diag feature survived the HAL split and the merge with
upstream M7–M8 (branch `hal-m7m8`, local, unpushed): still
feature-gated (`diag-m5`), still off by default, normal builds
unchanged by it, and the merged gate is green plain and with the
feature (230/230 both). A sandbox diag boot of the merged kernel
(rv64-emu, `-smp 4`) shows hart 0's `first-tick` and tick-100
summary lines and no secondary lines at all — expected, because
the emulator's HSM never starts secondaries; it proves the diag
path runs on the merged tree, nothing about secondary harts.
M7/M8 have since been defined, finished and pushed
(display surface pipeline; networking first slice), which
supersedes the "M7 is still undefined" line in Next steps below.
The on-box diag boot on real QEMU with `-smp 4` is still owed,
and is still the only thing that can name the M5 case. The
history below is as written in December; read it with this note
on top.

## Starting point

- Last commit: `1eb27a6`, 2026-12-08, "RustV fresh kernel M1-M6: manifest-driven init, initctl, seat (gate 161/161)".
- M1–M6 all gated in the sandbox (rv64-emu CLI). The sandbox emulator's HSM
  never starts secondaries, so **no sandbox boot exercises a secondary hart
  at all** — the M5 per-hart timer/IPI code is untested on any platform
  except for its host unit tests.
- Open item (README.md): under `-smp 4` on a real QEMU installation the display goes
  black and sh/hello/compositor never run. M3 on-box (2026-12-08 ~15:26,
  `-smp 4`, 10,900 ticks, zero faults) *did* prove `smp: 4 harts up` —
  but in M3 secondaries only printed hello and parked in `wfi` with
  interrupts off. M5 is the first milestone that arms a per-hart timer
  and enables interrupts on secondaries, so the M5 delta is the suspect
  set, not the bring-up itself.

## What was checked by reading (no blind fixes)

Secondary path, in order:
1. `_start` (secondary): waits `BSS_READY`, sets `gp`/`tp`=hart id,
   `sp`=own 16 KiB stack, calls `rustv_secondary_main`.
2. `rustv_secondary_main` (`kernel/src/lib.rs`): `trap::init_stvec()`
   (sets `sscratch` to this hart's `HartCb` first, then `stvec` to
   `riscv_trap_entry`), prints `hart N up`, `smp::mark_up`,
   `timer::arm_first(hart)` (SBI TIME `set_timer(time + 100_000)`),
   `trap::enable_timer_ipi()` (`sie` |= SSIE|STIE, `sstatus.SIE` = 1),
   then `park()` (`wfi` loop).
3. Timer trap: entry branches on SPP — S-mode traps use the park-loop
   stack, so `HartCb.kstack_top` (0 until a U-mode task runs) is not
   on that path. Handler: `timer::on_tick` (count, re-arm, print
   every 100) → `ipc::drain_for` → `tasks::yield_current` →
   `schedule()` (current=None, no Ready task → Idle, returns without
   switching — the secondary-with-no-tasks path is explicitly handled).

No single smoking gun was found by reading alone. Candidates the
diag distinguishes, rather than guesses:
- (a) `stvec` / `sscratch` wrong on secondaries → first timer trap
  faults in the entry (would print `riscv: FAULT kernel …; halting`
  for that hart) or lands at address 0.
- (b) `sie` / `sstatus.SIE` not actually set on secondaries →
  timer pending but never taken.
- (c) Timer programmed but never fired → SBI TIME / `stimecmp`
  is the suspect, not `stvec`. Note the sandbox cannot tell (c)
  from (b) at all, because secondaries never run there.
- (d) Timer fires, but the handler wedges (spinlock / `yield_current`
  / `drain_for` on a hart with no tasks) → first-tick line appears
  once, then nothing, and hart 0's tick-100 summary shows the
  secondary stuck at 1.

## Diag implementation (this work)

Feature-gated, off by default — a normal build is exactly the M6 code:

- `kernel/src/diag.rs` (new): `CsrDump` (`sip`/`sie`/`sstatus`/`stvec`/
  `sscratch`/`time`/`deadline`/`ticks`/`up_mask`), bit helpers
  (`timer_pending`, `ipi_pending`, `timer_enabled`, `ipi_enabled`,
  `interrupts_enabled`, `timer_armed`, `deadline_passed_without_tick`),
  `read_csrs` / `dump_here` / `print_tick_summary`. Host tests pin
  the bit positions and the "deadline passed with 0 ticks" signature.
- `kernel/src/timer.rs`: `deadline_on(hart)` getter for the programmed
  deadline; `on_tick` prints `first-tick` once per hart and, from
  hart 0 at tick 100, the per-hart tick summary — diag builds only.
- `kernel/src/lib.rs`: `pub mod diag;` and, in `rustv_secondary_main`,
  a `secondary-armed` dump right after `enable_timer_ipi()` — diag
  builds only.
- `kernel/Cargo.toml`: `[features] diag-m5 = []`.
- `README.md`: Known open items updated to point at the diag kernel.

Deliberate non-goal: `stimecmp` is **not** read directly. It is the
Sstc CSR; if Sstc is not implemented, reading it faults with an
illegal instruction and would kill the hart being diagnosed. The
SBI-programmed deadline is the correct proxy.

## Build & run (the reference machine, real QEMU)

```sh
cargo build --manifest-path tools/manifest-gen/Cargo.toml
cargo build --target riscv64gc-unknown-none-elf -p rustv-seat -p rustv-initctl -p rustv-init -p rustv-net
cargo build --target riscv64gc-unknown-none-elf --features diag-m5 -p rustv-fresh-kernel
cp target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel builds/rustv-fresh-kernel-diag-m5
qemu-system-riscv64 -machine virt -smp 4 -m 512M -display none -serial stdio \
  -bios default -kernel builds/rustv-fresh-kernel-diag-m5 \
  -drive file=$HOME/workspace/rustv/disk-riscv.img,format=raw,if=none,id=hd0 \
  -device virtio-blk-device,drive=hd0 -device virtio-gpu-device \
  -netdev user,id=net0 -device virtio-net-device,netdev=net0,mac=52:54:00:12:34:56 \
  -device virtio-keyboard-device -device virtio-mouse-device
```

Do NOT use `run-qemu.sh` for the diag boot — it rebuilds via
`build-ordered.sh` without the feature and would boot the plain
(non-diag) kernel.

## How to read the diag output

| Observation | Meaning |
|---|---|
| No `secondary-armed` line for hart 1/2/3 | That hart never finished bring-up (before the timer). Suspect HSM / `_start` / `init_stvec`, not the timer. |
| `secondary-armed` present, `sie` lacks bit 5, or `sstatus` lacks bit 1 | Timer/IPI never enabled on that hart. Suspect `enable_timer_ipi` / `sstatus`. |
| `secondary-armed` present with `sie`=0x22, `sstatus` SIE=1, `deadline`=`time`+100000, but no `first-tick` | Timer programmed but never fired. Suspect SBI TIME / `stimecmp` (case c). |
| `first-tick` appears once, then that hart's count stays at 1 in the tick-100 summary | Timer fired once, handler wedged (case d). Suspect `drain_for` / `yield_current` / spinlocks on an empty scheduler. |
| `first-tick` for all harts, tick-100 summary shows all harts advancing | Secondary timers work — the black-screen fault is elsewhere (GPU / compositor / task placement), and the M5 issue as stated is not reproduced by this diag. |
| `riscv: FAULT kernel …` from a secondary hart | Trap entry / `sscratch` / `HartCb` fault (case a). Note the `sepc`/`scause`/`stval` in that line. |

## Gate status (this work)

- First gate run, 2026-12-09 (`scripts/gate-diag.sh`, log
  `GATE-DIAG.log`): **3 passed, 4 failed** — then fixed, re-ran,
  **7 passed, 0 failed** (2026-12-09 19:59 UTC).
- `cargo test --lib` (first attempt): **failed to resolve
  offline** — the workspace root resolves all members, and
  `userspace/proto` needs `postcard =1.2.0` / `serde =1.0.228`
  (exact), which were not in this sandbox's registry cache
  (cache had serde 1.0.229, no postcard crate). Fix: run the
  gate online (no `CARGO_NET_OFFLINE`), so cargo fetches those
  exact versions from crates.io.
- The one real test failure in the first run was my own new
  test: `deadline_on_starts_at_zero_and_rejects_out_of_range`
  asserted `deadline_on(0) == 0`, but tests run in parallel in
  one process sharing the deadline table, and
  `arm_first_rejects_an_out_of_range_hart` arms hart 0 first
  (deadline 100_000). Fixed by rewriting the test to be
  order-independent (`deadline_on_rejects_out_of_range_and_arm_first_programs_it`:
  out-of-range reads 0; arming hart 7, which no other test
  touches, programs one tick from now).
- Final counts: **167/167** — kernel 148 (M6's 142 + 5 diag +
  1 timer), proto 6, init 6, initctl 2, rt 4, seat 1 — plain
  and with `--features diag-m5`.
- `fmt`: scoped to `kernel/src/diag.rs` + `kernel/src/timer.rs`
  (both clean). Repo-wide `cargo fmt --check` fails under this
  sandbox's rustfmt 1.100.1 across dozens of pre-existing M6
  files (formatted with an older rustfmt); a whole-repo
  reformat is out of scope. The two `unused_mut` warnings in
  `diag.rs` are fixed.
- `clippy --lib` host and `--target riscv64gc-unknown-none-elf`:
  both pass. Host clippy is lib-only: `--all-targets` also
  builds the no_std kernel *bin* for the host, which cannot
  link there (no global allocator, unwinding panics need
  std) — pre-existing shape, not a diag failure. 5 warnings
  remain, all pre-existing `needless_range_loop` in `fs.rs` /
  `rustfs.rs` from the newer clippy.
- Target builds (plain and diag) pass. Diag ELF
  `builds/rustv-fresh-kernel-diag-m5`: 4,052,760 bytes,
  sha256 `194778c4f2d0ee149d3649ecd0de18b99971b4e95a648df0d552e49be9abc4d2`.
- `scripts/gate-diag.sh` runs the full gate (scoped fmt, test
  plain + diag, clippy host + target, plain + diag target
  builds) and logs to `GATE-DIAG.log`; run it with
  `CARGO_BUILD_JOBS=1` — four repo workers compile in parallel
  here and memory is tight.
- `cargo build --target riscv64gc-unknown-none-elf` (plain, no feature):
  must stay clean — the diag code must not change a normal build.
- `cargo build --target riscv64gc-unknown-none-elf --features diag-m5`:
  diag kernel ELF, for the on-machine boot above.
- Sandbox boot: cannot prove anything about secondaries (emulator HSM
  never starts them) — do not report a sandbox boot as M5 proof.
- On-box diag boot: **still owed**. This file + `diag.rs` are the
  preparation for it, not the verdict.

## Next steps (after the on-box diag boot)

1. Read the diag lines against the table above and name the case (a–d).
2. Fix only the named case, in the smallest change that addresses it,
   with a host test where the logic is host-testable.
3. Re-run the full M6 gate (`cargo test --lib`, target build, clippy),
   then the diag boot again on real QEMU.
4. Remove the diag instrumentation (or leave it feature-off) before
   calling the fix done — design rule 4.
5. M7 is still undefined — do not invent it; that needs a maintainer decision.
