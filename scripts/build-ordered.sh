#!/bin/sh
# Ordered build for the M8 fresh kernel (and the only correct
# build order for M6+).
#
# Cargo does not know the build order: the kernel's build.rs
# EMBEDS the userspace ELFs, so the userspace programs must be
# compiled BEFORE the kernel, or the kernel embeds empty files
# for them (and boots without a seat / initctl — the display
# stays dark and `initctl` answers -ENOENT). A plain
# `cargo build --target riscv64gc-unknown-none-elf` at the
# workspace root builds everything in dependency order, which
# does NOT include this embedding edge. So:
#
#   1. manifest-gen (the host tool — it cannot build for the
#      riscv64 bare-metal target, so it has its own workspace)
#   2. the userspace programs for riscv64 (seat, initctl, init,
#      net, hello, sh, compositor, terminal) — init's build.rs runs manifest-gen on services.toml
#   3. the kernel for riscv64 (embeds the userspace ELFs)
#   4. report sizes + SHAs
#
# Usage: scripts/build-ordered.sh [kernel-name]
#   kernel-name defaults to rustv-fresh-kernel-m8; the final
#   ELF is copied to builds/<kernel-name> (a versioned,
#   immutable path — never hand out the live target path).
#   UPDATE THE DEFAULT EVERY MILESTONE, or pass the name
#   explicitly: a stale default OVERWRITES the previous
#   milestone's frozen copy (M7's first run did exactly that
#   to the M6 copy, which had to be deleted as mislabelled —
#   the M6 source survives on GitHub at head 1eb27a63, the
#   M6 binary itself is lost from the workspace).
set -e
cd "$(dirname "$0")/.."

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_NET_OFFLINE=true

NAME="${1:-rustv-fresh-kernel-m8}"
EMU_TARGET="riscv64gc-unknown-none-elf"

echo "== 1/3 manifest-gen (host tool)"
cargo build --manifest-path tools/manifest-gen/Cargo.toml

echo "== 2/3 userspace programs (seat, initctl, init, net, hello, sh, compositor, terminal) for $EMU_TARGET"
cargo build --target "$EMU_TARGET" -p rustv-seat -p rustv-initctl -p rustv-init -p rustv-net -p rustv-hello -p rustv-sh -p rustv-compositor -p rustv-terminal

echo "== 3/3 kernel for $EMU_TARGET (embeds the userspace ELFs)"
cargo build --target "$EMU_TARGET" -p rustv-fresh-kernel

ELF="target/$EMU_TARGET/debug/rustv-fresh-kernel"
mkdir -p builds
cp "$ELF" "builds/$NAME"
echo "== built builds/$NAME"
ls -la "builds/$NAME"
sha256sum "builds/$NAME"
echo "== userspace ELFs embedded (sizes; workspace target dir)"
for p in seat initctl init net hello sh compositor terminal; do
    f="target/$EMU_TARGET/debug/$p"
    if [ -f "$f" ]; then
        echo "  $p: $(stat -c%s "$f") bytes"
    else
        echo "  $p: MISSING (kernel will boot without it)"
    fi
done
