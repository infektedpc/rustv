#!/bin/sh
# Gate script for the M5 diag work (diag-m5 feature), kept as
# the whole-tree gate after the HAL split and the M7-M8 merge
# (branch hal-m7m8).
#
# Runs, in order, and reports PASS/FAIL per step (does not stop
# at the first failure, so one run shows the whole picture):
#   1. fmt --check
#   2. cargo test --lib (host, plain) — M6 gate was 161/161;
#      diag work added 6, the HAL split moved tests into
#      rustv-hal, upstream M7-M8 added the rest, the display
#      cleanup and the sh rewrite (2026-12-22) the rest,
#      then the terminal rewrite + sh sink seam
#      (2026-12-22) 9 more, then 2026-12-26 rounds
#      (hello.txt accept-either +1, DHCP renewal +3),
#      then 2026-12-27 DNS + IP byte-order seam
#      (kernel +9, net +1), then 2026-12-29 gateway-routed
#      ping + ping-by-name (kernel +4, net +1), then
#      2026-12-29 sleep_until (kernel +1, init +1), then
#      2026-12-29 net blocks/sleeps (net +1), then
#      2026-12-29 input_wait (kernel +1, compositor +1,
#      terminal +1), then 2026-12-29 sleep_ms (rt +1), then
#      2026-12-30 ICMP error fast-fail (kernel +2),
#      2026-12-31 net strict arity (net +1);
#      tree expects 299/299 (kernel 171, hal 58, init 7,
#      initctl 2, net 8, proto 10, rt 7, seat 1, hello 2,
#      sh 11, fb 4, compositor 6, terminal 12).
#   3. cargo test --lib --features diag-m5 (host, diag on)
#   4. cargo clippy --lib (host)
#   5. cargo clippy --lib --target riscv64gc-unknown-none-elf
#   6. cargo build --target riscv64gc-unknown-none-elf -p rustv-fresh-kernel (plain)
#   7. cargo build --target riscv64gc-unknown-none-elf --features diag-m5 -p rustv-fresh-kernel
#      (diag ELF copied to builds/rustv-fresh-kernel-diag-m5)
#
# Notes:
# - Needs network on first run: userspace/proto depends on
#   postcard 1.2.0 / serde 1.0.228 (exact), which are not in
#   every sandbox registry cache. Do NOT run with
#   CARGO_NET_OFFLINE=true unless those crates are cached.
# - CARGO_BUILD_JOBS=1 is recommended in this sandbox: four
#   repo workers compile in parallel and memory is tight.
# - The kernel build embeds userspace ELFs. Every program
#   is fresh-tree now (terminal was the last, 2026-12-22);
#   the old-tree fallback in kernel/build.rs only matters
#   on a box whose fresh userspace was not built first —
#   use scripts/build-ordered.sh for a bootable kernel. The diag kernel is for
#   the on-machine QEMU boot (see DIAG-M5.md), not for a
#   sandbox boot (the emulator never starts secondaries).
# - No push to GitHub. Local work only.
#
# Usage: scripts/gate-diag.sh [log-file]
#   log-file defaults to GATE-DIAG.log in the repo root.
set -u
cd "$(dirname "$0")/.."

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"

LOG="${1:-GATE-DIAG.log}"
: > "$LOG"
echo "== M5 diag gate — $(date -u +%Y-%m-%dT%H:%M:%SZ) — log: $LOG" | tee -a "$LOG"

PASS=0
FAIL=0
step() {
    name="$1"; shift
    echo "--- $name" | tee -a "$LOG"
    if "$@" >>"$LOG" 2>&1; then
        echo "PASS: $name" | tee -a "$LOG"
        PASS=$((PASS + 1))
    else
        echo "FAIL: $name (exit $?)" | tee -a "$LOG"
        FAIL=$((FAIL + 1))
    fi
}

# fmt: scoped to the files this work owns. Repo-wide `cargo fmt
# --check` fails on this sandbox's rustfmt 1.100.1 across dozens
# of pre-existing M6 files (the tree was formatted with an
# older rustfmt); a whole-repo reformat is out of scope here.
step "fmt --check (diag.rs, timer.rs)" rustfmt --edition 2021 --check kernel/src/diag.rs kernel/src/timer.rs
# HAL split: every HAL file must stay fmt-clean too (the
# kernel's other files still drift under rustfmt 1.100.1 —
# out of scope, see above).
step "fmt --check (hal/)" rustfmt --edition 2021 --check hal/src/*.rs
step "test --lib (plain)" cargo test --lib
step "test --lib --features diag-m5" cargo test --lib --features diag-m5
# clippy host: lib targets only. --all-targets also builds the
# no_std kernel *bin* for the host, which cannot link there
# (no global allocator, unwinding panics need std) — a
# pre-existing shape, not a diag failure.
step "clippy --lib (host)" cargo clippy --lib
step "clippy --lib --target riscv64gc-unknown-none-elf" cargo clippy --lib --target riscv64gc-unknown-none-elf
step "build --target riscv64gc-unknown-none-elf (plain)" cargo build --target riscv64gc-unknown-none-elf -p rustv-fresh-kernel
step "build --target riscv64gc-unknown-none-elf --features diag-m5" cargo build --target riscv64gc-unknown-none-elf --features diag-m5 -p rustv-fresh-kernel

if [ -f target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel ]; then
    mkdir -p builds
    cp target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel builds/rustv-fresh-kernel-diag-m5
    echo "== diag ELF: builds/rustv-fresh-kernel-diag-m5" | tee -a "$LOG"
    ls -la builds/rustv-fresh-kernel-diag-m5 | tee -a "$LOG"
    sha256sum builds/rustv-fresh-kernel-diag-m5 | tee -a "$LOG"
fi

echo "== RESULT: $PASS passed, $FAIL failed" | tee -a "$LOG"
[ "$FAIL" -eq 0 ]
