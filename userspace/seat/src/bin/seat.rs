//! The freestanding seat-manager binary: only the entry point.
//! All logic lives in the library (`rustv_seat`).

#![no_std]
#![no_main]

rustv_rt::panic_handler!();
rustv_rt::entry!(rustv_seat::main);
