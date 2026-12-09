//! The freestanding initctl binary: only the entry point.
//! All logic lives in the library (`rustv_initctl`).

#![no_std]
#![no_main]

rustv_rt::panic_handler!();
rustv_rt::entry!(rustv_initctl::main);
