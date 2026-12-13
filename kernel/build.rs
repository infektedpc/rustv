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
//!    (Joel's box: the old-tree checkout)
//! 3. `~/workspace/rustv/rustv-<name>/target/riscv64gc-unknown-none-elf/debug/<name>`
//!    (this sandbox's old tree — the fallback for the programs
//!    the fresh tree has not rewritten yet: hello, sh,
//!    compositor, terminal)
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
//! spawn table answers -ENOENT for it.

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

    for name in PROGRAMS {
        let mut found: Option<PathBuf> = None;
        // 1. The fresh tree first (the tree being built — its
        // programs are always the current ones).
        let ws_target = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("..")
            .join("target")
            .join("riscv64gc-unknown-none-elf")
            .join("debug")
            .join(name);
        if ws_target.is_file() {
            found = Some(ws_target);
        } else {
            // A standalone (non-workspace) build of a fresh
            // userspace crate lands in its own target dir.
            let candidate = fresh_root
                .join(name)
                .join("target")
                .join("riscv64gc-unknown-none-elf")
                .join("debug")
                .join(name);
            if candidate.is_file() {
                found = Some(candidate);
            }
        }
        // 2/3. The old tree (Joel's box, then this sandbox) —
        // the fallback for the programs the fresh tree has not
        // rewritten yet (hello, sh, compositor, terminal).
        if found.is_none() {
            for root in [env_root.as_ref(), Some(&sandbox_root)].into_iter().flatten() {
                let candidate = root
                    .join(format!("rustv-{name}"))
                    .join("target")
                    .join("riscv64gc-unknown-none-elf")
                    .join("debug")
                    .join(name);
                if candidate.is_file() {
                    found = Some(candidate);
                    break;
                }
            }
        }
        let dest = out_dir.join(format!("{name}.elf"));
        match found {
            Some(src) => {
                fs::copy(&src, &dest).expect("copy userspace ELF");
                println!("cargo:rerun-if-changed={}", src.display());
            }
            None => {
                fs::write(&dest, []).expect("write empty userspace ELF");
                println!(
                    "cargo:warning=userspace program '{name}' not found; \
                     kernel will boot without it"
                );
            }
        }
        println!("cargo:rerun-if-env-changed=RUSTV_USERSPACE_DIR");
    }
}
