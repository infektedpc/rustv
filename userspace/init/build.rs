//! Build script: compile `services.toml` into the postcard blob
//! the kernel embeds, and link the init binary at its slot base.
//!
//! The manifest compiler is a host tool (`tools/manifest-gen`,
//! its own workspace — it uses std + files and cannot build for
//! the riscv64 bare-metal target). The ordered build script builds
//! it first; this script runs the already-built binary on
//! `services.toml` and writes `services.bin` into OUT_DIR. When
//! the tool (or the manifest) is missing, an empty blob is
//! emitted with a warning and init falls back to its built-in
//! service list at runtime — a kernel that boots without a
//! manifest is more useful than no kernel.
//!
//! The linker script is emitted here (TARGET-gated: a RISC-V
//! script on a host link produces a binary that segfaults on
//! startup — the same trap as the kernel's build.rs).

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace_root = manifest_dir.join("..").join("..");

    // Link at the init slot (0x85000000), TARGET-gated.
    if env::var("TARGET").as_deref() == Ok("riscv64gc-unknown-none-elf") {
        println!(
            "cargo:rustc-link-arg=-T{}",
            manifest_dir.join("linker.ld").display()
        );
    }
    println!("cargo:rerun-if-changed=linker.ld");

    // Compile the manifest.
    let toml = workspace_root.join("services.toml");
    let tool = env::var("RUSTV_MANIFEST_GEN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            workspace_root
                .join("tools")
                .join("manifest-gen")
                .join("target")
                .join("debug")
                .join("manifest-gen")
        });
    let dest = out_dir.join("services.bin");
    println!("cargo:rerun-if-changed={}", toml.display());
    println!("cargo:rerun-if-changed={}", tool.display());
    if !tool.is_file() {
        fs::write(&dest, []).expect("write empty services blob");
        println!(
            "cargo:warning=manifest-gen not built (run the ordered build script); \
             init will use its built-in service list"
        );
        return;
    }
    if !toml.is_file() {
        fs::write(&dest, []).expect("write empty services blob");
        println!("cargo:warning=services.toml not found; init will use its built-in service list");
        return;
    }
    let status = Command::new(&tool)
        .arg(&toml)
        .arg("-o")
        .arg(&dest)
        .status()
        .expect("run manifest-gen");
    if !status.success() {
        fs::write(&dest, []).expect("write empty services blob");
        println!("cargo:warning=manifest-gen failed; init will use its built-in service list");
    }
}
