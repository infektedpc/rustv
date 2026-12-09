//! The freestanding init binary: only the entry point.
//! All logic lives in the library (`rustv_init`).

#![no_std]
#![no_main]

rustv_rt::panic_handler!();
rustv_rt::entry!(rustv_init::main);
