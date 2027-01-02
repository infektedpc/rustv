//! Build script: embed the prebuilt userspace ELFs into the kernel.
//!
//! Lookup order per program:
//!
//! 1. `<fresh-workspace>/target/riscv64gc-unknown-none-elf/debug/<name>`
//!    (the fresh tree's own userspace crates — the tree being
//!    built, so its programs are always the current ones; init,
//!    seat and initctl live here, and the ordered build script
//!    builds them before the kernel)
//! 2. `$RUSTV_USERSPACE_DIR/rustv-<name>/target/riscv64gc-unknown-none-elf/debug/<name>`
//!    (the reference machine: the old-tree checkout)
//! 3. `~/workspace/rustv/rustv-<name>/target/riscv64gc-unknown-none-elf/debug/<name>`
//!    (this sandbox's old tree — a fallback only; every
//!    program is fresh-tree now: hello 2026-12-20,
//!    sh + compositor + terminal 2026-12-22)
//!
//! The order matters: the old tree still has a stale `init`
//! binary (its hardcoded 4-service list, no seat, no
//! manifest). Checking the old tree first embedded THAT init
//! into the M6 kernel — the seat never started, no grants ever
//! landed, and the compositor crash-looped on the M6
//! `fb_takeover` gate. The fresh tree always wins when it has
//! the program.
//!
//! If a program is missing, an empty file is emitted and the kernel
//! prints a loud warning at boot instead of failing the build — a
//! kernel that boots without hello is more useful than no kernel.
//! The loader reports `MissingElf` for the missing program and the
//! spawn table answers -ENOENT for it. Every candidate path is
//! declared `rerun-if-changed`, found or not, so a program that
//! appears (or moves up the lookup order) after a build that
//! missed it retriggers the embed instead of leaving the stale
//! empty file in the kernel.

use std::env;
use std::fs;
use std::path::PathBuf;

const PROGRAMS: [&str; 8] = [
    "hello",
    "sh",
    "init",
    "compositor",
    "terminal",
    "seat",
    "initctl",
    "net",
];

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    // The kernel links at 0x80200000 by its own script. The
    // script lives in the crate's build.rs (not the workspace
    // .cargo/config.toml) because every userspace program links
    // at a different base — a single -T in the shared config
    // would force the kernel's script onto all of them. The
    // absolute path survives any build cwd. Rebuild when the
    // script changes (M1 trap: Cargo does not track it).
    //
    // TARGET-GATED: build.rs runs for host builds too (the
    // unit-test binary), and a RISC-V linker script on a host
    // link produces a binary that segfaults on startup. Only
    // the riscv64 target gets the script.
    if env::var("TARGET").as_deref() == Ok("riscv64gc-unknown-none-elf") {
        println!(
            "cargo:rustc-link-arg=-T{}",
            manifest_dir.join("linker.ld").display()
        );
    }
    println!("cargo:rerun-if-changed=linker.ld");

    let env_root = env::var("RUSTV_USERSPACE_DIR").ok().map(PathBuf::from);
    let home = env::var("HOME").unwrap_or_default();
    let sandbox_root = PathBuf::from(home).join("workspace").join("rustv");
    // The fresh tree's own userspace crates (seat, initctl).
    let fresh_root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("..")
        .join("userspace");

    println!("cargo:rerun-if-env-changed=RUSTV_USERSPACE_DIR");

    for name in PROGRAMS {
        // Every candidate path, in lookup order:
        // 1. The fresh tree first (the tree being built — its
        //    programs are always the current ones): the
        //    workspace target dir, then a standalone
        //    (non-workspace) build's own target dir.
        // 2/3. The old tree (the reference machine via RUSTV_USERSPACE_DIR,
        //    then this sandbox) — fallback only; all programs
        //    are fresh-tree (terminal last, 2026-12-22), so a
        //    hit here means the fresh userspace was not built
        //    first (scripts/build-ordered.sh).
        let mut candidates = vec![
            PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
                .join("..")
                .join("target")
                .join("riscv64gc-unknown-none-elf")
                .join("debug")
                .join(name),
            fresh_root
                .join(name)
                .join("target")
                .join("riscv64gc-unknown-none-elf")
                .join("debug")
                .join(name),
        ];
        for root in [env_root.as_ref(), Some(&sandbox_root)].into_iter().flatten() {
            candidates.push(
                root.join(format!("rustv-{name}"))
                    .join("target")
                    .join("riscv64gc-unknown-none-elf")
                    .join("debug")
                    .join(name),
            );
        }
        // Declare EVERY candidate as a build input, found or
        // not. Cargo only re-runs this script when a declared
        // input changes; previously only the found ELF was
        // declared, so a program that was missing at build
        // time and appeared later (or appeared at a
        // higher-priority path) never retriggered the embed —
        // the kernel silently kept the stale empty ELF. With
        // all candidates declared, appearance, disappearance
        // and priority changes all re-run the lookup. The
        // cost: cargo re-runs this script (and recompiles
        // the kernel crate) on every build while any
        // candidate path is missing, since a missing file
        // cannot be fingerprinted. That is the price of
        // never embedding stale; it is one crate.
        for candidate in &candidates {
            println!("cargo:rerun-if-changed={}", candidate.display());
        }
        let found = candidates.into_iter().find(|c| c.is_file());
        let dest = out_dir.join(format!("{name}.elf"));
        match found {
            Some(src) => {
                fs::copy(&src, &dest).expect("copy userspace ELF");
            }
            None => {
                fs::write(&dest, []).expect("write empty userspace ELF");
                println!(
                    "cargo:warning=userspace program '{name}' not found; \
                     kernel will boot without it"
                );
            }
        }
    }
}
