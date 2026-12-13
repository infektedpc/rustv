//! User-memory access for the syscall dispatcher and the ELF
//! loader.
//!
//! # Caller contract (trust boundary — see HAL-DESIGN.md)
//!
//! Every fn here takes a raw user address and is a *safe* fn,
//! so its soundness rests on the caller having established
//! that the address is a valid userspace address before the
//! call:
//!
//! * Syscall buffers: the kernel validates `[addr, addr+len)`
//!   against the *calling* task's regions with
//!   `Task::buffer_ok` before a single byte is touched, and
//!   the dispatcher runs in trap context with SIE off, on the
//!   owning hart. `buffer_ok` is strictly stronger than the
//!   carve-out range check (`hal::vm::is_user_va`): every
//!   region lives inside `[0x8300_0000, 0x8A00_0000)`, so a
//!   `buffer_ok` pass implies `is_user_va`. HAL does not
//!   re-check the range here — the check would be dead code on
//!   every real call path — but the implication is what makes
//!   these fns sound: a user address is only ever a valid
//!   userspace VA when the kernel passes one the
//!   scheduler/loader established.
//! * Loader copies (`install`): the destination pages were
//!   just mapped R/W in the live root by `map_user_page`, the
//!   source ranges were validated by the ELF parser, and SUM
//!   is set; the loader runs at boot and in the spawn syscall,
//!   both with SIE off.
//!
//! The kernel's `sstatus.SUM` is set at boot and preserved in
//! the user-entry `sstatus`, so the hardware allows the
//! supervisor to touch user pages. The byte copies are plain
//! (non-volatile) `copy_nonoverlapping` / `write_bytes`: the
//! source of a `copy_to_user` is kernel memory and the
//! destination is user memory (and vice versa for
//! `copy_from_user`), so the two ranges never overlap. The
//! `user_slice` / `user_slice_mut` borrows are used
//! synchronously inside one syscall (or one loader step) and
//! never outlive it; no other reference to that user range is
//! live while the borrow exists.
//!
//! Host behaviour: the copies are plain memory copies, so the
//! host tests drive them with real heap buffers as the
//! "user" address — the fns never touch a real user VA on the
//! host, and no host test passes a carve-out address.

/// Copy kernel bytes into user memory at `dst`.
///
/// Caller contract: `[dst, dst + src.len())` was validated
/// (see the module docs); `src` and the destination do not
/// overlap.
pub fn copy_to_user(dst: usize, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    // SAFETY: caller contract above — `dst` is a validated
    // user address, the range is mapped R/W, SUM is set, and
    // the ranges do not overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len());
    }
}

/// Copy user memory at `src` into the kernel buffer `dst`.
///
/// Caller contract: `[src, src + dst.len())` was validated
/// (see the module docs); `dst` and the source do not overlap.
pub fn copy_from_user(dst: &mut [u8], src: usize) {
    if dst.is_empty() {
        return;
    }
    // SAFETY: caller contract above — `src` is a validated
    // user address, the range is mapped, SUM is set, and the
    // ranges do not overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len());
    }
}

/// Read one byte of user memory at `addr`.
///
/// Caller contract: `addr` was validated (see the module
/// docs).
pub fn read_user_byte(addr: usize) -> u8 {
    // SAFETY: caller contract above — `addr` is a validated
    // user address, the byte is mapped, SUM is set.
    unsafe { core::ptr::read(addr as *const u8) }
}

/// Write one byte of user memory at `addr`.
///
/// Caller contract: `addr` was validated (see the module
/// docs).
pub fn write_user_byte(addr: usize, b: u8) {
    // SAFETY: caller contract above — `addr` is a validated
    // user address, the byte is mapped R/W, SUM is set.
    unsafe { core::ptr::write(addr as *mut u8, b) }
}

/// Write `len` copies of `byte` into user memory at `dst`
/// (the BSS zeroing in the ELF loader).
///
/// Caller contract: `[dst, dst + len)` was validated (see the
/// module docs).
pub fn write_bytes_to_user(dst: usize, byte: u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller contract above — `dst` is a validated
    // user address, the range is mapped R/W, SUM is set.
    unsafe {
        core::ptr::write_bytes(dst as *mut u8, byte, len);
    }
}

/// Write `v` as two little-endian bytes at `addr` (the
/// `input_poll` event fields). Byte-wise, so the address needs
/// no alignment — the old `ptr::write::<u16>` required it.
///
/// Caller contract: `[addr, addr + 2)` was validated (see the
/// module docs).
pub fn write_user_u16(addr: usize, v: u16) {
    copy_to_user(addr, &v.to_le_bytes());
}

/// Write `v` as four little-endian bytes at `addr` (the
/// `input_poll` event value). Byte-wise, so the address needs
/// no alignment — the old `ptr::write::<i32>` required it.
///
/// Caller contract: `[addr, addr + 4)` was validated (see the
/// module docs).
pub fn write_user_u32(addr: usize, v: u32) {
    copy_to_user(addr, &v.to_le_bytes());
}

/// Borrow a validated user range as a shared slice (for
/// `write`, `fb_blit`, `surface_submit`: the kernel hands the
/// bytes to the fs / surface layer without copying them).
/// A zero length returns an empty slice without touching
/// `addr`.
///
/// Caller contract: `[addr, addr + len)` was validated (see
/// the module docs); the borrow is used synchronously inside
/// one syscall and no other reference to the range is live
/// while it exists. The `'static` lifetime is the API's way of
/// saying the borrow is not tied to any tracked input — it is
/// NOT a promise the memory lives forever, and the caller must
/// not hold the slice past the syscall (the same shape as
/// `StaticCell::get_mut`).
pub fn user_slice(addr: usize, len: usize) -> &'static [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: caller contract above — `addr` is a validated
    // user address, the range is mapped, SUM is set, and the
    // returned borrow is the only live reference to it.
    unsafe { core::slice::from_raw_parts(addr as *const u8, len) }
}

/// Borrow a validated user range as a mutable slice (for
/// `read`, `surface_read`, `task_list`: the fs / surface layer
/// writes the result straight into the caller's buffer). A
/// zero length returns an empty slice without touching `addr`.
///
/// Caller contract: `[addr, addr + len)` was validated (see
/// the module docs); the borrow is used synchronously inside
/// one syscall and no other reference to the range is live
/// while it exists. The `'static` lifetime is the API's way of
/// saying the borrow is not tied to any tracked input — it is
/// NOT a promise the memory lives forever, and the caller must
/// not hold the slice past the syscall (the same shape as
/// `StaticCell::get_mut`).
pub fn user_slice_mut(addr: usize, len: usize) -> &'static mut [u8] {
    if len == 0 {
        return &mut [];
    }
    // SAFETY: caller contract above — `addr` is a validated
    // user address, the range is mapped R/W, SUM is set, and
    // the returned borrow is the only live reference to it.
    unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real heap buffer standing in for user memory: on the
    /// host the copies are plain memory copies, so the buffer's
    /// own address is the "user" address.
    fn backing() -> [u8; 16] {
        [0u8; 16]
    }

    #[test]
    fn copy_to_and_from_user_roundtrips() {
        let mut buf = backing();
        let addr = buf.as_mut_ptr() as usize;
        copy_to_user(addr, b"hello");
        assert_eq!(&buf[..5], b"hello");
        let mut out = [0u8; 5];
        copy_from_user(&mut out, addr);
        assert_eq!(&out, b"hello");
    }

    #[test]
    fn empty_copies_touch_nothing() {
        // Address 0 with an empty range must not fault: the
        // fns return before dereferencing.
        copy_to_user(0, &[]);
        copy_from_user(&mut [], 0);
        write_bytes_to_user(0, 0, 0);
        assert_eq!(user_slice(0, 0), &[]);
        assert_eq!(user_slice_mut(0, 0), &mut []);
    }

    #[test]
    fn byte_and_word_access_is_little_endian() {
        let mut buf = backing();
        let addr = buf.as_mut_ptr() as usize;
        write_user_byte(addr, 0xab);
        assert_eq!(read_user_byte(addr), 0xab);
        write_user_u16(addr + 2, 0x1234);
        assert_eq!(&buf[2..4], &[0x34, 0x12]);
        write_user_u32(addr + 4, 0xdead_beef);
        assert_eq!(&buf[4..8], &[0xef, 0xbe, 0xad, 0xde]);
    }

    #[test]
    fn write_bytes_to_user_fills() {
        let mut buf = backing();
        let addr = buf.as_mut_ptr() as usize;
        write_bytes_to_user(addr, 0x55, 8);
        assert_eq!(&buf[..8], &[0x55; 8]);
        assert_eq!(buf[8], 0, "outside the range is untouched");
    }

    #[test]
    fn user_slices_borrow_the_backing() {
        let mut buf = backing();
        let addr = buf.as_mut_ptr() as usize;
        copy_to_user(addr, b"abcdef");
        assert_eq!(user_slice(addr, 6), b"abcdef");
        user_slice_mut(addr, 3).copy_from_slice(b"XYZ");
        assert_eq!(&buf[..6], b"XYZdef");
    }
}
