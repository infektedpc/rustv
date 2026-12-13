//! Volatile MMIO access, memory fences, and zeroed heap blocks
//! for device queue memory.
//!
//! # Caller contract (trust boundary — see HAL-DESIGN.md)
//!
//! The volatile `read_*` / `write_*` fns take a raw address and
//! are safe fns, so their soundness rests on the caller passing
//! only valid mapped addresses: an MMIO register address of a
//! device the kernel has probed (via the HAL's typed wrappers
//! in later phases, e.g. `virtio::PhysMmio`), or a RAM address
//! the kernel owns. Passing an unmapped, device-less, or
//! read-only-for-that-width address is a kernel bug, not a HAL
//! bug — the kernel upholds this by construction: drivers only
//! ever touch addresses handed out by DTB discovery / the
//! virtio probe, never an arbitrary integer.
//!
//! `leak_zeroed` is likewise a trust-boundary fn: the caller
//! must only use it with a type for which all-zeroes is a valid
//! value (plain device queue blocks — descriptors, rings, and
//! similar POD data). It must never be used with a type whose
//! zero bit-pattern is invalid (references, `NonNull`, enums
//! with no zero variant, ...).

use alloc::boxed::Box;

/// Volatile 8-bit read from `addr`.
pub fn read_volatile_u8(addr: usize) -> u8 {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u8` (any address is).
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}

/// Volatile 16-bit read from `addr`.
pub fn read_volatile_u16(addr: usize) -> u16 {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u16`.
    unsafe { core::ptr::read_volatile(addr as *const u16) }
}

/// Volatile 32-bit read from `addr`.
pub fn read_volatile_u32(addr: usize) -> u32 {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u32`.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

/// Volatile 64-bit read from `addr`.
pub fn read_volatile_u64(addr: usize) -> u64 {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u64`.
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

/// Volatile 8-bit write of `val` to `addr`.
pub fn write_volatile_u8(addr: usize, val: u8) {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u8` (any address is).
    unsafe { core::ptr::write_volatile(addr as *mut u8, val) }
}

/// Volatile 16-bit write of `val` to `addr`.
pub fn write_volatile_u16(addr: usize, val: u16) {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u16`.
    unsafe { core::ptr::write_volatile(addr as *mut u16, val) }
}

/// Volatile 32-bit write of `val` to `addr`.
pub fn write_volatile_u32(addr: usize, val: u32) {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u32`.
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
}

/// Volatile 64-bit write of `val` to `addr`.
pub fn write_volatile_u64(addr: usize, val: u64) {
    // SAFETY: caller contract above — `addr` is a valid mapped
    // MMIO / RAM address, aligned for a `u64`.
    unsafe { core::ptr::write_volatile(addr as *mut u64, val) }
}

/// Copy `len` bytes from `src_addr` to `dst_addr` (the
/// device-queue equivalent of `core::ptr::copy_nonoverlapping`).
///
/// Caller contract (trust boundary — see the module docs):
/// both ranges must be valid for `len` bytes, `dst_addr` must
/// be writable, and the ranges must not overlap. The kernel
/// upholds this by construction: the only callers are the
/// driver test sims, copying between a live backing store and
/// a guest buffer the driver handed the device.
pub fn copy_nonoverlapping(src_addr: usize, dst_addr: usize, len: usize) {
    // SAFETY: caller contract above — both ranges are valid
    // for `len` bytes, non-overlapping, `dst_addr` writable.
    unsafe {
        core::ptr::copy_nonoverlapping(src_addr as *const u8, dst_addr as *mut u8, len);
    }
}

/// Full memory barrier (`fence rw, rw`): orders all prior
/// loads/stores before all later ones. On the host it is a
/// no-op — host tests never touch real device memory.
#[cfg(target_arch = "riscv64")]
pub fn fence() {
    // SAFETY: `fence rw, rw` only orders memory accesses; it
    // has no other side effects and cannot fault.
    unsafe {
        core::arch::asm!("fence rw, rw");
    }
}

#[cfg(not(target_arch = "riscv64"))]
pub fn fence() {}

/// Allocate a zeroed `T` on the heap and leak it, returning a
/// `&'static mut T` — fresh memory for device queue blocks
/// (descriptors, rings), which must live for the device's whole
/// lifetime and be addressable as a plain pointer.
///
/// Caller contract: only for types where all-zeroes is a valid
/// value (see the module docs above).
pub fn leak_zeroed<T>() -> &'static mut T {
    // SAFETY: `Box::new_zeroed` hands out freshly allocated,
    // zeroed memory of exactly `T`'s size and alignment, and
    // the caller contract guarantees all-zeroes is a valid `T`.
    // `Box::leak` then gives it a `'static` lifetime, which is
    // sound because the block is never freed.
    Box::leak(unsafe { Box::new_zeroed().assume_init() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volatile_read_write_round_trips_over_a_stack_slot() {
        let mut slot_u8: u8 = 0;
        let addr = &raw mut slot_u8 as usize;
        write_volatile_u8(addr, 0xA5);
        assert_eq!(read_volatile_u8(addr), 0xA5);
        assert_eq!(slot_u8, 0xA5);

        let mut slot_u16: u16 = 0;
        let addr = &raw mut slot_u16 as usize;
        write_volatile_u16(addr, 0xBEEF);
        assert_eq!(read_volatile_u16(addr), 0xBEEF);

        let mut slot_u32: u32 = 0;
        let addr = &raw mut slot_u32 as usize;
        write_volatile_u32(addr, 0xDEAD_BEEF);
        assert_eq!(read_volatile_u32(addr), 0xDEAD_BEEF);

        let mut slot_u64: u64 = 0;
        let addr = &raw mut slot_u64 as usize;
        write_volatile_u64(addr, 0x0123_4567_89AB_CDEF);
        assert_eq!(read_volatile_u64(addr), 0x0123_4567_89AB_CDEF);
    }

    #[test]
    fn fence_is_a_no_op_on_the_host() {
        fence();
        fence();
    }

    #[test]
    fn leak_zeroed_returns_zeroed_memory() {
        let block = leak_zeroed::<[u64; 4]>();
        assert_eq!(*block, [0; 4]);
        block[2] = 42;
        assert_eq!(block[2], 42);
    }
}
