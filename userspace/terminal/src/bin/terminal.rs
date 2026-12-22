//! The freestanding terminal binary: only the entry
//! point. All logic lives in the library
//! (`rustv_terminal`).

#![no_std]
#![no_main]

rustv_rt::panic_handler!();
rustv_rt::entry!(rustv_terminal::main);
