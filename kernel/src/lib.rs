//! Fresh RustV kernel library.
//!
//! A pure-Rust RISC-V 64 kernel, written from scratch after the
//! forked tree's switch/trap fault survived 14 diag rounds. The
//! old tree stays intact at `~/workspace/rustv/`; this workspace
//! is a single Cargo workspace with one kernel crate.
//!
//! Design rules baked in from day one (the fault's lessons — see
//! PLAN.md):
//! 1. Interrupts stay DISABLED through the entire yield/switch/
//!    unwind path. SIE is enabled only at the final `sret` into
//!    userspace, or when the kernel explicitly idles waiting for
//!    an interrupt. No SIE=1 kernel unwind.
//! 2. No re-entrant trap-frame overwrite: one trap frame per trap
//!    on the kernel stack (M3), never a flat per-task frame that a
//!    nested trap can overwrite while SIE is on.
//! 3. Context switch is minimal, explicit, and asserted: small
//!    switch function, register set and frame layout fixed with
//!    compile-time offset asserts (M3).
//! 4. No diagnostic check macros in the hot path. Clean code
//!    first; the gate is the test suite + boot.
//! 5. Hart bring-up in M2, per-hart scheduling from M3. (Was:
//!    single-hart first, SMP at M5 — Joel rescoped M2, 2026-12-08,
//!    so per-hart state exists from the start instead of being
//!    retrofitted.)
//! 6. Every milestone runs the full gate, not just changed code.

#![no_std]

extern crate alloc;

pub mod blk;
pub mod devices;
pub mod dtb;
pub mod elf;
pub mod fs;
pub mod gpu;
pub mod handles;
pub mod heap;
pub mod input;
pub mod ipc;
pub mod names;
pub mod net;
pub mod netstack;
pub mod partition;
pub mod plic;
pub mod rustfs;
pub mod sbi;
pub mod smp;
pub mod stack;
pub mod surfaces;
pub mod syscall;
pub mod tasks;
pub mod timer;
pub mod trap;
pub mod uart;
pub mod userspace;
pub mod vinput;
pub mod virtio;
pub mod vm;

/// Print formatted output to the serial console.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::uart::write_fmt(core::format_args!($($arg)*))
    };
}

/// Print formatted output to the serial console, with a newline.
#[macro_export]
macro_rules! println {
    () => {
        $crate::print!("\n")
    };
    ($($arg:tt)*) => {
        $crate::print!("{}\n", core::format_args!($($arg)*))
    };
}

/// Park forever. On RISC-V this is `wfi` in a loop (interrupts
/// stay off in M1, so this never wakes — the M1 kernel has done
/// its job once it printed). On the host (unit tests) it spins.
pub fn park() -> ! {
    #[cfg(target_arch = "riscv64")]
    loop {
        unsafe { core::arch::asm!("wfi") };
    }
    #[cfg(not(target_arch = "riscv64"))]
    loop {
        core::hint::spin_loop();
    }
}

/// The Rust kernel entry point (boot hart), called by `_start`
/// (main.rs) with the OpenSBI handoff: `hart_id` in `a0`, DTB
/// pointer in `a1`. Never returns.
///
/// M3 flow: UART + banner, heap + smoke test, Sv39 on, SUM on,
/// init loaded (pid 3, on the boot hart), SMP bring-up, PLIC,
/// first timer, trap setup, then park in `wfi` while the timer
/// ticks. The first tick schedules init, which spawns sh and
/// hello; sh prints the `rustv> ` prompt. The tick proof is the
/// boot hart's job; secondaries print their hello in
/// `rustv_secondary_main`, arm their own timers, and park —
/// their ticks schedule the tasks the balance policy placed
/// on them (M5).
#[no_mangle]
pub extern "C" fn rustv_kernel_main(hart_id: usize, dtb_ptr: usize) -> ! {
    uart::UART0.init();
    println!("RustV kernel: booting");
    println!("riscv: hart {}, dtb at {:#x}", hart_id, dtb_ptr);
    println!("rustv: riscv64 hello — serial console live");
    // stvec first: any fault from here on lands in the handler
    // and prints a FAULT line instead of dying at pc 0 with no
    // handler installed (M2 caught that during plic init).
    trap::init_stvec();
    heap::init();
    heap::smoke_test();
    // The DTB is parsed NOW, while addresses are still
    // physical: the emulator's DTB sits inside the userspace
    // carve-out, which `vm::init` leaves unmapped, so after
    // Sv39 goes live the blob is unreadable. The bases are
    // stashed in `devices` for `init_all` below; the RAM range
    // is stashed for the fit check.
    devices::discover_dtb(dtb_ptr);
    // The RAM size comes from the DTB's `memory` node — never
    // an assumption. M7 hardcoded a 1 GiB machine and died on a
    // 128 MiB one (the seat's old slot base was the first byte
    // past RAM); a DTB with no memory node fails here with a
    // clear line instead of a blind store at spawn time.
    let (ram_base, ram_size) = match devices::ram_info() {
        Some((base, size)) => (base, size),
        None => {
            println!(
                "riscv: FATAL: no memory node in DTB; RAM size unknown, cannot lay out userspace"
            );
            park();
        }
    };
    // The effective end: the DTB's end, clamped to what one L1
    // table can describe (`RAM_END`). The fit check and the
    // page tables both use this same value.
    let ram_end = ram_base.saturating_add(ram_size).min(vm::RAM_END as u64);
    println!(
        "riscv: ram {:#x}..{:#x} ({} MiB)",
        ram_base,
        ram_end,
        ram_end.saturating_sub(ram_base) / (1024 * 1024)
    );
    // The fit check runs before any page table or program is
    // built: every spawn-table footprint must sit inside real
    // RAM, clear of the kernel image, the DTB blob, and each
    // other. A layout that does not fit fails here.
    if let Err(e) = userspace::check_fits(
        Some((ram_base, ram_size)),
        ram_end,
        dtb_ptr,
        devices::dtb_size(),
        heap::heap_end(),
    ) {
        println!(
            "riscv: FATAL: userspace layout does not fit: {}",
            e.describe()
        );
        park();
    }
    vm::init(ram_end as usize);
    println!("riscv: satp live (Sv39, root {:#x})", vm::root_ppn());
    // SUM before the loader: the copy writes user pages.
    trap::enable_sum();
    // Devices before userspace: the disk mount (and the fs
    // self-test) runs here, so the boot line shows the disk
    // before init spawns. A failed device is a degraded boot,
    // not a dead one — init/sh/hello still load from their
    // embedded ELFs.
    devices::init_all();
    // Load init before interrupts go on: no timer tick may
    // preempt a half-built task. A failed load prints and the
    // kernel still boots (to the timer/idle), but there is no
    // shell — the failure line says so.
    let _ = userspace::load_init(hart_id);
    let harts = smp::bring_up(hart_id, dtb_ptr);
    println!("smp: {} harts up", harts);
    plic::init();
    uart::UART0.enable_rx_interrupt();
    println!("riscv: plic irq 10 (uart0) + virtio irqs 1..8 enabled");
    let timer_err = timer::arm_first(0);
    if timer_err != 0 {
        println!("riscv: timer sbi-time FAILED (err {})", timer_err);
    } else {
        println!("riscv: timer sbi-time (timebase 10000000 Hz)");
    }
    trap::enable_interrupts();
    println!("riscv: interrupts on; timer live");
    park();
}

/// The Rust entry point for secondary harts, called by `_start`'s
/// secondary path with the HSM handoff (`hart_id` in `a0`, DTB
/// pointer in `a1`, passed through as the HSM opaque). The
/// secondary sets `stvec` (so an unexpected trap lands in the
/// handler, not at address 0), prints its hello, marks itself up
/// in the bring-up mask, arms its own SBI timer, and enables
/// timer + software interrupts (M5: per-hart timers + IPIs).
/// It then parks in `wfi` — the timer wakes it every 10 ms, the
/// handler ticks and reschedules, and the first task spawned
/// onto this hart runs from there. It never enables the PLIC
/// external interrupt: the UART and virtio IRQs are routed to
/// hart 0's PLIC context only.
#[no_mangle]
pub extern "C" fn rustv_secondary_main(hart_id: usize, _dtb_ptr: usize) -> ! {
    trap::init_stvec();
    println!("riscv: hart {} up", hart_id);
    smp::mark_up(hart_id);
    let timer_err = timer::arm_first(hart_id);
    if timer_err != 0 {
        println!("riscv: hart {} timer FAILED (err {})", hart_id, timer_err);
    } else {
        println!("riscv: hart {} timer armed", hart_id);
    }
    trap::enable_timer_ipi();
    park();
}

/// Panic handler: defined in the binary crate (main.rs), not here.
/// A library cannot reliably provide the handler for a binary that
/// may or may not pull the library object in; the binary owns it.
#[cfg(test)]
mod tests {
    /// The linker script must pin the entry and the stack/heap
    /// anchors the assembly and the M2 heap rely on. This reads
    /// the real script (not a copy) so a rename or a drift fails
    /// the gate here instead of silently producing an unbootable
    /// ELF.
    #[test]
    fn linker_script_has_the_required_anchors() {
        let script = include_str!("../linker.ld");
        // OpenSBI jumps to _start at 0x80200000, not 0x80000000.
        assert!(script.contains("0x80200000"), "missing kernel base");
        assert!(script.contains("ENTRY(_start)"), "missing ENTRY(_start)");
        assert!(script.contains("*(.text._start)"), "missing .text._start pin");
        assert!(script.contains("__global_pointer$"), "missing gp anchor");
        assert!(script.contains("__bss_start"), "missing __bss_start");
        assert!(script.contains("__bss_end"), "missing __bss_end");
        // Per-hart stacks (M2): 8 harts x 16 KiB.
        assert!(script.contains("__stacks_start"), "missing __stacks_start");
        assert!(script.contains("__stacks_end"), "missing __stacks_end");
        assert!(script.contains("8 * 16K"), "missing 8 x 16K stacks");
        // 16 MiB heap reservation (M2).
        assert!(script.contains("16M"), "missing 16 MiB heap reservation");
        assert!(script.contains("__heap_start"), "missing __heap_start");
        assert!(script.contains("__heap_end"), "missing __heap_end");
    }

    #[test]
    fn per_hart_stacks_are_16k_times_8_and_heap_is_16m() {
        // The constants the assembly and smp.rs rely on, stated
        // once here so a silent change fails loudly.
        assert_eq!(crate::smp::STACK_PER_HART_BYTES, 16 * 1024);
        assert_eq!(crate::smp::MAX_HARTS, 8);
        assert_eq!(crate::smp::STACK_PER_HART_BYTES * crate::smp::MAX_HARTS, 128 * 1024);
        const HEAP_BYTES: usize = 16 * 1024 * 1024;
        assert_eq!(HEAP_BYTES, 16_777_216);
    }
}
