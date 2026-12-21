//! The freestanding hello binary: only the entry point.
//! All logic lives in the library (`rustv_hello`).

#![no_std]
#![no_main]

rustv_rt::panic_handler!();
rustv_rt::entry!(rustv_hello::main);
