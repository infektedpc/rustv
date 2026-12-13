//! Heap allocator: a first-fit free-list over the 16 MiB region
//! the linker script reserves (`__heap_start..__heap_end`).
//!
//! HAL home of the allocator (moved wholesale from the kernel in
//! phase 2 of the HAL split). The `#[global_allocator]` static
//! itself stays in the kernel (`kernel/src/lib.rs`): a static
//! item contains no unsafe, only the `GlobalAlloc` impl is
//! unsafe and that lives here. `init` / `smoke_test` take the
//! kernel's `LockedHeap` as a parameter so there is exactly one
//! heap in the crate graph.
//!
//! Design (simple, correct, no bump-only dead end):
//! - Every block starts with a 16-byte header (`size`, `next`).
//!   The payload follows the header, so the header of an allocated
//!   block is always at `payload - 16` and `free` can recover the
//!   block size from it.
//! - The free list is kept sorted by address, and `free` coalesces
//!   with adjacent neighbours, so the heap does not fragment into
//!   slivers over repeated alloc/free cycles.
//! - Allocations are 16-byte aligned at minimum. For a larger
//!   alignment the payload is rounded up; the gap before the
//!   payload's header becomes its own free block when it is at
//!   least `MIN_BLOCK_SIZE`, otherwise the block is skipped
//!   (first-fit continues) — a block is never used in a way that
//!   would lose track of its own header.
//! - Out of memory returns null; the allocator never panics.
//! - Single-hart for now: the global allocator wraps `Heap` in a
//!   spinlock. M5 (SMP) verdict: the single lock stands —
//!   secondaries allocate rarely (task stacks at spawn, surface
//!   pixels), contention is negligible, and a per-hart heap
//!   would fragment the 16 MiB reservation for no gain.

#[cfg(target_arch = "riscv64")]
use core::alloc::GlobalAlloc;
use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

/// Minimum alignment of any allocation.
pub const HEAP_ALIGN: usize = 16;
/// Smallest block the allocator will track: a header (16) plus a
/// 16-byte payload. Anything smaller cannot hold a header and a
/// usable payload, so splits and prefixes below this size are
/// absorbed into the neighbouring allocation instead.
pub const MIN_BLOCK_SIZE: usize = 32;

/// Size of a block header: `size` + `next`.
const HEADER_SIZE: usize = core::mem::size_of::<FreeBlock>();

/// A free block: the header sits at the block's start, the payload
/// (while free, unused) follows. While allocated, only `size` is
/// live — `next` is stale until the block is freed again.
#[repr(C)]
struct FreeBlock {
    /// Total block size in bytes, including this header.
    size: usize,
    /// Next free block (address order), null at the end.
    next: *mut FreeBlock,
}

/// Round `v` up to a multiple of `align` (align is a power of two).
const fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

/// The heap itself: a sorted free list over one region. `Heap` is
/// a plain struct so host tests can drive it over a stack buffer;
/// the global allocator (riscv64 only) wraps one in a spinlock.
pub struct Heap {
    head: *mut FreeBlock,
    start: usize,
    end: usize,
}

// SAFETY: the heap holds raw pointers; it is only ever
// touched through the spinlock (single hart in M2), which is
// what makes this sound. M5 revisits the locking shape.
unsafe impl Send for Heap {}

impl Heap {
    /// An empty heap (no region yet).
    pub const fn empty() -> Self {
        Self {
            head: null_mut(),
            start: 0,
            end: 0,
        }
    }

    /// Initialise over `[start, end)`, aligned in to 16 bytes.
    /// One free block covers the whole region. Idempotent enough
    /// for boot: called once, before any allocation.
    pub fn init(&mut self, start: usize, end: usize) {
        let start = align_up(start, HEAP_ALIGN);
        let end = end & !(HEAP_ALIGN - 1);
        self.start = start;
        self.end = end;
        if end.saturating_sub(start) >= MIN_BLOCK_SIZE {
            let block = start as *mut FreeBlock;
            // SAFETY: `start..end` is the caller-provided heap
            // region, at least MIN_BLOCK_SIZE bytes (checked
            // above); writing a header at its start stays inside
            // the region.
            unsafe {
                (*block).size = end - start;
                (*block).next = null_mut();
            }
            self.head = block;
        } else {
            self.head = null_mut();
        }
    }

    /// Bytes currently free (walks the list; a diagnostic, not
    /// something the hot path should call).
    pub fn free_bytes(&self) -> usize {
        let mut total = 0;
        let mut cur = self.head;
        while !cur.is_null() {
            // SAFETY: `cur` is null (loop ends) or a live free
            // block reached from `head` by following `next`
            // links the allocator itself maintains; its header
            // is readable.
            unsafe {
                total += (*cur).size;
                cur = (*cur).next;
            }
        }
        total
    }

    /// Total heap bytes (the region, after alignment).
    pub fn total_bytes(&self) -> usize {
        self.end - self.start
    }

    /// Allocate `layout`. Returns null on out-of-memory.
    pub fn alloc(&mut self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(HEAP_ALIGN);
        let size = align_up(layout.size().max(HEAP_ALIGN), HEAP_ALIGN);
        // Walk with a link pointer so unlinking/splitting needs no
        // special-casing for the head.
        let mut link: *mut *mut FreeBlock = &mut self.head;
        // SAFETY: `link` points at `head` or a live free block's
        // `next` field (invariant: it is only ever reassigned to
        // `&mut (*block).next` of a live block below); the
        // pointee is a valid free-block pointer or null.
        while !unsafe { *link }.is_null() {
            // SAFETY: `*link` was just checked non-null in the
            // loop condition; it is a live free block.
            let block = unsafe { *link };
            // SAFETY: `block` is a live free block; its header
            // is readable.
            let (block_addr, block_size) = unsafe { (block as usize, (*block).size) };
            let block_end = block_addr + block_size;
            // The payload must sit `HEADER_SIZE` after a header
            // that is itself 16-byte aligned, and at `align`.
            let payload = align_up(block_addr + HEADER_SIZE, align);
            let header = payload - HEADER_SIZE;
            let prefix = header - block_addr;
            // The prefix becomes its own free block only when it
            // is big enough to hold a header; a 16-byte prefix
            // cannot, so this block is unusable at this alignment
            // and first-fit moves on (the header must stay
            // findable from the payload, always at payload - 16).
            if prefix != 0 && prefix < MIN_BLOCK_SIZE {
                // SAFETY: `block` is a live free block; its
                // `next` field is a valid link slot.
                link = unsafe { &mut (*block).next };
                continue;
            }
            let need_end = payload + size;
            if need_end > block_end {
                // SAFETY: `block` is a live free block; its
                // `next` field is a valid link slot.
                link = unsafe { &mut (*block).next };
                continue;
            }
            // Suffix after the allocation.
            let suffix_start = align_up(need_end, HEAP_ALIGN);
            let suffix_size = block_end.saturating_sub(suffix_start);
            // The allocated block spans [alloc_start, alloc_end):
            // from the header (or the block start when a prefix
            // was split off, the header is the block start) to the
            // end of the payload plus any absorbed suffix.
            let alloc_start = header;
            let alloc_end = if suffix_size >= MIN_BLOCK_SIZE {
                suffix_start
            } else {
                block_end
            };
            let alloc_size = alloc_end - alloc_start;
            // SAFETY: `alloc_start` is the header of a live free
            // block (inside `block`'s range, 16-byte aligned),
            // so writing its size stays inside the heap region.
            unsafe {
                // Record the size in the allocated header so
                // `dealloc` can recover it from the payload.
                *(alloc_start as *mut usize) = alloc_size;
            }
            // Unlink this block; splice in the prefix and/or
            // suffix free blocks that remain.
            // SAFETY: `block` is a live free block; its `next`
            // field is readable.
            let next = unsafe { (*block).next };
            if prefix >= MIN_BLOCK_SIZE {
                // The prefix stays a free block at the old address.
                // SAFETY: `block` is a live free block; writing
                // its header stays inside the heap region.
                unsafe {
                    (*block).size = prefix;
                    (*block).next = null_mut();
                }
                if suffix_size >= MIN_BLOCK_SIZE {
                    let suffix = suffix_start as *mut FreeBlock;
                    // SAFETY: `suffix_start` is inside the old
                    // block's range (the suffix of a live free
                    // block), so writing its header stays inside
                    // the heap region; `next` is the live
                    // successor link.
                    unsafe {
                        (*suffix).size = suffix_size;
                        (*suffix).next = next;
                        (*block).next = suffix;
                    }
                } else {
                    // SAFETY: `block` is a live free block;
                    // writing its `next` stays inside the heap.
                    unsafe {
                        (*block).next = next;
                    }
                }
                // SAFETY: `link` points at `head` or a live free
                // block's `next` field; writing a live block
                // pointer there keeps the list valid.
                unsafe {
                    *link = block;
                }
            } else if suffix_size >= MIN_BLOCK_SIZE {
                let suffix = suffix_start as *mut FreeBlock;
                // SAFETY: `suffix_start` is inside the old
                // block's range (the suffix of a live free
                // block), so writing its header stays inside the
                // heap region; `link` points at `head` or a live
                // free block's `next` field.
                unsafe {
                    (*suffix).size = suffix_size;
                    (*suffix).next = next;
                    *link = suffix;
                }
            } else {
                // SAFETY: `link` points at `head` or a live free
                // block's `next` field; writing the live
                // successor link there keeps the list valid.
                unsafe {
                    *link = next;
                }
            }
            return payload as *mut u8;
        }
        null_mut()
    }

    /// Free a pointer previously returned by `alloc`. The block's
    /// size comes from its header (`payload - 16`); the block is
    /// re-inserted in address order and coalesced with adjacent
    /// free neighbours.
    pub fn dealloc(&mut self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let header = (ptr as usize - HEADER_SIZE) as *mut FreeBlock;
        // SAFETY: `ptr` came from `alloc`, whose payload always
        // sits HEADER_SIZE bytes after its header; the header
        // word is readable. A foreign pointer would read a
        // plausible-looking size and is rejected below when it
        // is under MIN_BLOCK_SIZE.
        let size = unsafe { *(header as *const usize) };
        if size < MIN_BLOCK_SIZE {
            return; // Not one of ours; ignore rather than corrupt.
        }
        // SAFETY: `header` is the header of a block `alloc`
        // handed out (its size just read back is at least
        // MIN_BLOCK_SIZE); writing its fields stays inside the
        // heap region.
        unsafe {
            (*header).size = size;
            (*header).next = null_mut();
        }
        // Insert in address order.
        let mut link: *mut *mut FreeBlock = &mut self.head;
        loop {
            // SAFETY: `link` points at `head` or a live free
            // block's `next` field; the pointee is a valid
            // free-block pointer or null.
            let cur = unsafe { *link };
            if cur.is_null() || cur as usize >= header as usize {
                break;
            }
            // SAFETY: `cur` is a live free block (checked
            // non-null above); its `next` field is a valid link
            // slot.
            link = unsafe { &mut (*cur).next };
        }
        // SAFETY: `link` points at `head` or a live free block's
        // `next` field; the pointee is a valid free-block
        // pointer or null.
        let next = unsafe { *link };
        // SAFETY: `header` is the block being freed and `link`
        // points at `head` or a live free block's `next` field;
        // linking them keeps the list valid.
        unsafe {
            (*header).next = next;
            *link = header;
        }
        // Coalesce with the next block when adjacent.
        if !next.is_null() && (header as usize + size) == next as usize {
            // SAFETY: `header` is the block just freed and
            // `next` is the live free block immediately after
            // it; both headers are inside the heap region.
            unsafe {
                (*header).size += (*next).size;
                (*header).next = (*next).next;
            }
        }
        // Coalesce with the previous block when adjacent. The
        // previous block is the one whose `next` is `header` now;
        // find it by walking from the head (the list is short in
        // practice and free is not a hot path in M2).
        let mut cur = self.head;
        while !cur.is_null() {
            // SAFETY: `cur` is a live free block reached from
            // `head` by following `next` links; its `next`
            // field is readable.
            let cur_next = unsafe { (*cur).next };
            if cur_next == header {
                // SAFETY: `cur` is a live free block; its `size`
                // field is readable.
                let cur_end = cur as usize + unsafe { (*cur).size };
                if cur_end == header as usize {
                    // SAFETY: `cur` and `header` are adjacent
                    // live free blocks; merging their headers
                    // stays inside the heap region.
                    unsafe {
                        (*cur).size += (*header).size;
                        (*cur).next = (*header).next;
                    }
                }
                break;
            }
            cur = cur_next;
        }
    }
}

/// A spinlock: one atomic flag. Single-hart in M2, so contention
/// is impossible in practice; the lock exists so the global
/// allocator can be `Sync` and so M5 has a shape to extend.
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: the inner data is only ever touched through a
// guard, which exists only while the lock is held, so sharing
// a `SpinLock` across harts cannot alias the data.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        SpinLockGuard { lock: self }
    }
}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

impl<T> core::ops::Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: a guard only exists while the lock is held
        // (created by `lock()`, released on drop), so no other
        // guard or direct access can alias this data.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as `deref` above — the lock is held for the
        // guard's whole lifetime, so this is the only access.
        unsafe { &mut *self.lock.data.get() }
    }
}

/// The global allocator: one heap behind a lock.
///
/// The type itself is available on every target so the kernel
/// can name its `#[global_allocator]` static (and call `init` /
/// `smoke_test` on it) in code that also compiles on the host;
/// only the `GlobalAlloc` impl is riscv64-gated.
pub struct LockedHeap {
    inner: SpinLock<Heap>,
}

impl LockedHeap {
    pub const fn new() -> Self {
        Self {
            inner: SpinLock::new(Heap::empty()),
        }
    }

    pub fn init(&self, start: usize, end: usize) {
        self.inner.lock().init(start, end);
    }

    pub fn free_bytes(&self) -> usize {
        self.inner.lock().free_bytes()
    }

    pub fn total_bytes(&self) -> usize {
        self.inner.lock().total_bytes()
    }
}

impl Default for LockedHeap {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: every allocation is served from the single heap
// behind the spinlock, and every free returns a block `alloc`
// handed out; the lock makes both atomic with respect to other
// harts. The allocator never hands out overlapping live blocks
// (see `Heap::alloc` / `Heap::dealloc`).
#[cfg(target_arch = "riscv64")]
unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.inner.lock().alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.inner.lock().dealloc(ptr, layout)
    }
}

/// Initialise the global heap from the linker-script reservation.
///
/// Takes the kernel's `LockedHeap` (the `#[global_allocator]`
/// static lives in the kernel, not here) and initialises it
/// over `__heap_start..__heap_end`. On the host there is no
/// reservation: a no-op (host tests drive `Heap` directly over
/// stack buffers).
pub fn init(alloc: &LockedHeap) {
    #[cfg(target_arch = "riscv64")]
    {
        extern "C" {
            static __heap_start: u8;
            static __heap_end: u8;
        }
        // SAFETY: the linker script defines `__heap_start` /
        // `__heap_end` as the bounds of the 16 MiB heap
        // reservation; taking their addresses only reads the
        // symbol values, never the memory there.
        let (start, end) = unsafe {
            (
                &__heap_start as *const u8 as usize,
                &__heap_end as *const u8 as usize,
            )
        };
        alloc.init(start, end);
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = alloc;
}

/// End of the kernel image + heap reservation (the kernel's
/// high-water mark: the image, the boot stacks and the 16 MiB
/// heap all sit below it). The fit check uses it as the
/// boundary no userspace footprint may cross. On the host
/// there is no reservation: 0.
pub fn heap_end() -> usize {
    #[cfg(target_arch = "riscv64")]
    {
        extern "C" {
            static __heap_end: u8;
        }
        // SAFETY: the linker script defines `__heap_end` as the
        // end of the heap reservation; taking its address only
        // reads the symbol value, never the memory there.
        unsafe { &__heap_end as *const u8 as usize }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

/// Boot smoke test (riscv64 only): exercise the real global
/// allocator with `Box` and `Vec`, free everything, reallocate,
/// and return `(total_bytes, free_bytes)`. A failure panics,
/// which halts the boot loudly instead of limping on with a
/// broken heap. The HAL has no console, so the kernel prints
/// the result line.
///
/// On the host this is stats-only: there is no global heap
/// reservation, and the `Box`/`Vec` exercise would run against
/// the host allocator rather than `alloc`.
#[cfg(target_arch = "riscv64")]
pub fn smoke_test(alloc: &LockedHeap) -> (usize, usize) {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    let a = Box::new([0xABu8; 128]);
    let mut v = Vec::with_capacity(64);
    v.extend_from_slice(b"rustv-heap");
    let b = Box::new(0x1234_5678u64);
    assert_eq!(a[0], 0xAB);
    assert_eq!(*b, 0x1234_5678);
    assert_eq!(&v[..], b"rustv-heap");
    drop(a);
    drop(v);
    drop(b);
    // Reallocate after freeing everything: proves the free-list
    // hands the memory back instead of leaking it.
    let c = Box::new([0xCDu8; 256]);
    assert_eq!(c[0], 0xCD);
    drop(c);
    (alloc.total_bytes(), alloc.free_bytes())
}

#[cfg(not(target_arch = "riscv64"))]
pub fn smoke_test(alloc: &LockedHeap) -> (usize, usize) {
    (alloc.total_bytes(), alloc.free_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    fn fresh_heap(buf: &mut [u8]) -> Heap {
        let mut heap = Heap::empty();
        let start = buf.as_mut_ptr() as usize;
        heap.init(start, start + buf.len());
        heap
    }

    #[test]
    fn alloc_free_roundtrip_and_coalescing() {
        let mut buf = [0u8; 4096];
        let mut heap = fresh_heap(&mut buf);
        assert_eq!(heap.total_bytes(), 4096);
        assert_eq!(heap.free_bytes(), 4096);
        let p1 = heap.alloc(layout(64, 8));
        let p2 = heap.alloc(layout(128, 16));
        assert!(!p1.is_null() && !p2.is_null() && p1 != p2);
        // SAFETY: `p1` / `p2` are live allocations of 64 / 128
        // bytes just returned by this heap; writing and reading
        // those ranges stays inside the test buffer.
        unsafe {
            core::ptr::write_bytes(p1, 0xAA, 64);
            core::ptr::write_bytes(p2, 0xBB, 128);
            assert_eq!(*p1, 0xAA);
            assert_eq!(*p2, 0xBB);
        }
        heap.dealloc(p1, layout(64, 8));
        heap.dealloc(p2, layout(128, 16));
        assert_eq!(heap.free_bytes(), 4096);
        // After freeing everything, one big allocation fits.
        let p3 = heap.alloc(layout(4000, 8));
        assert!(!p3.is_null());
        heap.dealloc(p3, layout(4000, 8));
        assert_eq!(heap.free_bytes(), 4096);
    }

    #[test]
    fn alignment_is_honoured() {
        let mut buf = [0u8; 8192];
        let mut heap = fresh_heap(&mut buf);
        // Fragment the front first so later blocks start at odd
        // offsets; large alignments must still land exactly.
        let _small = heap.alloc(layout(17, 8));
        for align in [16usize, 64, 256, 1024, 4096] {
            let p = heap.alloc(layout(64, align));
            assert!(!p.is_null(), "align {align} failed");
            assert_eq!(p as usize % align, 0, "align {align} violated");
            heap.dealloc(p, layout(64, align));
        }
    }

    #[test]
    fn out_of_memory_returns_null() {
        let mut buf = [0u8; 256];
        let mut heap = fresh_heap(&mut buf);
        let p = heap.alloc(layout(1024, 8));
        assert!(p.is_null());
        // The heap is still usable afterwards.
        let q = heap.alloc(layout(32, 8));
        assert!(!q.is_null());
    }

    #[test]
    fn split_and_reuse() {
        let mut buf = [0u8; 1024];
        let mut heap = fresh_heap(&mut buf);
        let a = heap.alloc(layout(64, 8));
        let b = heap.alloc(layout(64, 8));
        heap.dealloc(a, layout(64, 8));
        // The freed 64-byte block is reusable for a same-size alloc.
        let c = heap.alloc(layout(64, 8));
        assert!(!c.is_null());
        assert_eq!(c, a);
        heap.dealloc(b, layout(64, 8));
        heap.dealloc(c, layout(64, 8));
        assert_eq!(heap.free_bytes(), 1024);
    }

    #[test]
    fn free_null_is_a_noop() {
        let mut buf = [0u8; 256];
        let mut heap = fresh_heap(&mut buf);
        heap.dealloc(null_mut(), layout(8, 8));
        assert_eq!(heap.free_bytes(), 256);
    }

    #[test]
    fn tiny_heap_has_no_usable_block() {
        let mut buf = [0u8; 16];
        let mut heap = fresh_heap(&mut buf);
        assert_eq!(heap.free_bytes(), 0);
        assert!(heap.alloc(layout(8, 8)).is_null());
    }
}
