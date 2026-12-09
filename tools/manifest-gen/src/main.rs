//! The manifest compiler (M6, R1): `services.toml` -> postcard blob.
//!
//! Usage: `manifest-gen services.toml -o services.bin`
//!
//! The TOML is parsed with `basic-toml` (a small TOML parser
//! that works on the host), validated with the same rules PID 1
//! applies to the blob at boot (`Manifest::validate`), and
//! serialized with postcard. A manifest that fails validation
//! is rejected here, loudly, with the reason — a bad manifest
//! never reaches the kernel. PID 1 re-validates the blob at
//! boot anyway, so a hand-built blob cannot smuggle a bad
//! service in either.

use std::env;
use std::fs;
use std::process::ExitCode;

use rustv_proto::Manifest;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 || args[2] != "-o" {
        eprintln!("usage: manifest-gen <services.toml> -o <services.bin>");
        return ExitCode::from(2);
    }
    let toml_path = &args[1];
    let out_path = &args[3];
    let text = match fs::read_to_string(toml_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("manifest-gen: cannot read {}: {}", toml_path, e);
            return ExitCode::from(1);
        }
    };
    let manifest: Manifest = match basic_toml::from_str(&text) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("manifest-gen: {}: TOML parse error: {}", toml_path, e);
            return ExitCode::from(1);
        }
    };
    if let Err(e) = manifest.validate() {
        eprintln!("manifest-gen: {}: invalid manifest: {}", toml_path, e);
        return ExitCode::from(1);
    }
    let blob = match postcard::to_allocvec(&manifest) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("manifest-gen: postcard serialization failed: {}", e);
            return ExitCode::from(1);
        }
    };
    if let Err(e) = fs::write(out_path, &blob) {
        eprintln!("manifest-gen: cannot write {}: {}", out_path, e);
        return ExitCode::from(1);
    }
    println!(
        "manifest-gen: {} services -> {} ({} bytes)",
        manifest.services.len(),
        out_path,
        blob.len()
    );
    for s in &manifest.services {
        println!("  {} (exec {}, restart {:?})", s.name, s.exec, s.restart);
    }
    ExitCode::SUCCESS
}
