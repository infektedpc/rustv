#!/bin/sh
# Boot the fresh RustV kernel.
#
# On the reference machine (QEMU installed): boots under QEMU exactly as the
# old tree does — 4 harts, 512 MiB, serial to stdio, OpenSBI
# as the BIOS, kernel at 0x80200000 — with the disk attached
# (M4): virtio-blk + gpu + net + keyboard + mouse, in that
# command-line order (slot 0 blk, slot 1 gpu, slot 2 net, slot 3
# keyboard, slot 4 mouse).
#
# In this sandbox (no QEMU): falls back to the rv64-emu CLI in
# --kernel mode (OpenSBI-style S-mode handoff + DTB, UART to
# stdout), with --disk for the virtio-blk slot. Set RV64_EMU to
# point at a different emulator binary.
# The 50M instruction budget is deliberate: one tick is 100k
# cycles, so 100 ticks need 10M steps plus boot — 50M leaves room
# for ~500 ticks of proof.
set -e
cd "$(dirname "$0")"

export PATH="$HOME/.cargo/bin:$PATH"

# M6: the build order matters (the kernel embeds the userspace
# ELFs, so the userspace programs must be compiled first — see
# scripts/build-ordered.sh). `cargo build` at the workspace
# root does NOT guarantee that order.
scripts/build-ordered.sh
ELF="target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel"
# Disk image (8,422,912 B, sha256 ea831e67...c08) is not in git.
# Look beside this script first, then one level up — on the reference machine
# it lives at Workspace/disk-riscv.img, beside the rustv/ checkout
# (hit 2026-12-22: QEMU died "No such file or directory").
# RUSTV_DISK overrides both.
if [ -n "${RUSTV_DISK:-}" ]; then
    DISK="$RUSTV_DISK"
elif [ -f "$PWD/disk-riscv.img" ]; then
    DISK="$PWD/disk-riscv.img"
elif [ -f "$PWD/../disk-riscv.img" ]; then
    DISK="$PWD/../disk-riscv.img"
else
    echo "error: disk-riscv.img not found in $PWD or $PWD/.." >&2
    echo "copy it beside run-qemu.sh, or set RUSTV_DISK=/path/to/disk-riscv.img" >&2
    exit 1
fi

if command -v qemu-system-riscv64 >/dev/null 2>&1; then
    exec qemu-system-riscv64 \
        -machine virt -smp 4 -m 512M \
        -display none -serial stdio \
        -bios default -kernel "$ELF" \
        -drive file="$DISK",format=raw,if=none,id=hd0 \
        -device virtio-blk-device,drive=hd0 \
        -device virtio-gpu-device \
        -netdev user,id=net0 -device virtio-net-device,netdev=net0,mac=52:54:00:12:34:56 \
        -device virtio-keyboard-device \
        -device virtio-mouse-device
else
    EMU="${RV64_EMU:-$HOME/workspace/rv64-emu/target/debug/rv64-emu}"
    # Options go BEFORE the kernel path: everything after it is
    # treated as program arguments, not emulator options.
    exec "$EMU" --kernel --smp 4 --disk "$DISK" --max-instructions 50000000 "$ELF"
fi
