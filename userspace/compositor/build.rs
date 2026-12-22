//! Build script: link the compositor binary at its slot base
//! (TARGET-gated — a RISC-V script on a host link produces a
//! binary that segfaults on startup).

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    if env::var("TARGET").as_deref() == Ok("riscv64gc-unknown-none-elf") {
        println!(
            "cargo:rustc-link-arg=-T{}",
            manifest_dir.join("linker.ld").display()
        );
    }
    println!("cargo:rerun-if-changed=linker.ld");
}
