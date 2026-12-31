//! Linux cold-page pre-fault helpers for MDBX and XSEG reads.
//!
//! [`willneed_slice`] page-aligns and bounds-checks a live mapping, then issues
//! `madvise(MADV_WILLNEED)`. [`prefetch_file_ranges`] does the same through
//! `posix_fadvise`, or through an opt-in `io_uring` read queue (`--db.io-uring`).
//! Off Linux, and when the kernel refuses a hint (`EPERM` under a restricted
//! seccomp profile), every call is a no-op and the caller keeps its ordinary
//! read path.

use std::{
    fs::File,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock, PoisonError};

/// Successful `MADV_WILLNEED` / file-prefetch hints since process start (tests).
static HINTS: AtomicU64 = AtomicU64::new(0);
/// `--db.io-uring` was requested.
static WANT_URING: AtomicBool = AtomicBool::new(false);
/// The ring opened and is usable.
static URING_ON: AtomicBool = AtomicBool::new(false);

/// Host page size, at least 4096.
pub fn page_bytes() -> usize {
    #[cfg(target_os = "linux")]
    {
        rustix::param::page_size()
    }
    #[cfg(not(target_os = "linux"))]
    {
        4096
    }
}

/// Hints issued since the process started.
pub fn hints() -> u64 {
    HINTS.load(Ordering::Relaxed)
}

/// Ask for the opt-in `io_uring` batched reader. Off by default.
pub fn set_io_uring(on: bool) {
    WANT_URING.store(on, Ordering::Relaxed);
    if on {
        let _ = uring_ready();
    } else {
        URING_ON.store(false, Ordering::Relaxed);
    }
}

/// Whether `--db.io-uring` was requested.
pub fn io_uring_requested() -> bool {
    WANT_URING.load(Ordering::Relaxed)
}

/// Whether the `io_uring` queue is open.
pub fn io_uring_active() -> bool {
    URING_ON.load(Ordering::Relaxed)
}

/// Apply `--db.io-uring` and return the single startup line when the operator
/// asked for the queue: either that it is on, or why the process fell back.
pub fn configure_io_uring(want: bool) -> Option<String> {
    set_io_uring(want);
    if !want {
        return None;
    }
    if io_uring_active() {
        Some(
            "db: --db.io-uring is on: cold DiskFlat and XSEG ranges use a batched read queue"
                .into(),
        )
    } else {
        Some(
            "db: --db.io-uring is off: the kernel refused the queue, falling back to madvise and the ordinary prefetch"
                .into(),
        )
    }
}

/// Page-align `[off, off+len)` inside a mapping of `map_len` bytes.
///
/// `None` when the range is empty, overflows, or runs past `map_len`. The
/// returned `(start, len)` is page-aligned at `start` and covers the original
/// bytes, clipped to the last page of the mapping.
pub fn aligned_bounds(map_len: usize, off: usize, len: usize) -> Option<(usize, usize)> {
    if len == 0 || map_len == 0 {
        return None;
    }
    let end = off.checked_add(len)?;
    if off >= map_len || end > map_len {
        return None;
    }
    let page = page_bytes();
    if page == 0 || !page.is_power_of_two() {
        return None;
    }
    let start = off & !(page - 1);
    let last = end - 1;
    let stop = last.checked_add(page)? & !(page - 1);
    let stop = stop.min(map_len);
    if start >= map_len || stop <= start {
        return None;
    }
    Some((start, stop - start))
}

/// Hint the kernel to bring the pages of `bytes` into the page cache.
///
/// The slice must be a live mapping. Unaligned starts are rounded down; a
/// range that would leave the slice is refused.
pub fn willneed_slice(bytes: &[u8]) -> bool {
    willneed_range(bytes, 0, bytes.len())
}

/// [`willneed_slice`] of `map[off..off+len]`.
pub fn willneed_range(map: &[u8], off: usize, len: usize) -> bool {
    let Some((start, n)) = aligned_bounds(map.len(), off, len) else {
        return false;
    };
    advise_ptr(map.as_ptr().wrapping_add(start), n)
}

/// Hint every slice. Empty slices are skipped.
pub fn willneed_slices(slices: &[&[u8]]) {
    for s in slices {
        let _ = willneed_slice(s);
    }
}

/// Hint a file range. Uses the `io_uring` queue when it is on, else `fadvise`.
pub fn willneed_file(file: &File, off: u64, len: u64) {
    if len == 0 {
        return;
    }
    prefetch_file_ranges(file, &[(off, len)]);
}

/// Hint every `(offset, length)` of `file`. One `io_uring` submit when the
/// queue is on; otherwise one `fadvise` per range.
pub fn prefetch_file_ranges(file: &File, ranges: &[(u64, u64)]) {
    if ranges.is_empty() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        if uring_ready() && uring_read_ranges(file, ranges) {
            HINTS.fetch_add(ranges.len() as u64, Ordering::Relaxed);
            return;
        }
        for &(off, len) in ranges {
            if len == 0 {
                continue;
            }
            let n = std::num::NonZeroU64::new(len);
            if rustix::fs::fadvise(file, off, n, rustix::fs::Advice::WillNeed).is_ok() {
                HINTS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, ranges);
    }
}

/// Prefetch the MDBX pages that hold `keys` of the flat tables.
///
/// Returns `true` when the walker found the mapping and issued at least one
/// hint. A parse miss returns `false` and the caller keeps the thread-pool
/// prefetch. Reads stay with MDBX: this only asks the kernel to bring pages in.
pub fn prefetch_flat(env: &crate::mdbx::Env, keys: &[(crate::mdbx::T, &[u8])]) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_flat::prefetch(env, keys)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (env, keys);
        false
    }
}

fn advise_ptr(ptr: *const u8, len: usize) -> bool {
    if ptr.is_null() || len == 0 {
        return false;
    }
    let page = page_bytes();
    if page == 0 || !(ptr as usize).is_multiple_of(page) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        #[allow(unsafe_code)]
        // SAFETY: `ptr..ptr+len` is a page-aligned range of a live mapping the
        // caller still holds. `MADV_WILLNEED` does not unmap or change bytes.
        let ok = unsafe {
            rustix::mm::madvise(
                ptr as *mut std::ffi::c_void,
                len,
                rustix::mm::Advice::WillNeed,
            )
        }
        .is_ok();
        if ok {
            HINTS.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ptr, len);
        false
    }
}

fn uring_ready() -> bool {
    if !WANT_URING.load(Ordering::Relaxed) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        linux_uring::ready()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn uring_read_ranges(file: &File, ranges: &[(u64, u64)]) -> bool {
    linux_uring::read_ranges(file, ranges)
}

#[cfg(target_os = "linux")]
mod linux_uring {
    use super::*;
    use rustix::fd::AsFd;
    use rustix::io_uring::{
        io_uring_cqe, io_uring_enter, io_uring_params, io_uring_setup, io_uring_sqe,
        IoringEnterFlags, IoringFeatureFlags, IoringOp, IORING_OFF_CQ_RING, IORING_OFF_SQES,
        IORING_OFF_SQ_RING,
    };
    use rustix::mm::{mmap, munmap, MapFlags, ProtFlags};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicU32, Ordering as AtomOrd};

    const ENTRIES: u32 = 64;
    const READ_CAP: usize = 64 << 10;

    struct Map {
        ptr: *mut std::ffi::c_void,
        len: usize,
    }
    #[allow(unsafe_code)]
    unsafe impl Send for Map {}

    impl Drop for Map {
        fn drop(&mut self) {
            if !self.ptr.is_null() && self.len > 0 {
                #[allow(unsafe_code)]
                unsafe {
                    let _ = munmap(self.ptr, self.len);
                }
            }
        }
    }

    struct Ring {
        fd: rustix::fd::OwnedFd,
        sq: Map,
        cq: Map,
        sqes: Map,
        sq_tail: *const AtomicU32,
        sq_mask: u32,
        sq_array: *mut u32,
        cq_head: *const AtomicU32,
        cq_tail: *const AtomicU32,
        cq_mask: u32,
        cqes: *mut io_uring_cqe,
        sqe_ptr: *mut io_uring_sqe,
    }
    #[allow(unsafe_code)]
    unsafe impl Send for Ring {}

    static RING: Mutex<Option<Ring>> = Mutex::new(None);
    static PROBED: OnceLock<bool> = OnceLock::new();

    pub(super) fn ready() -> bool {
        *PROBED.get_or_init(|| match Ring::open() {
            Ok(r) => {
                *RING.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
                URING_ON.store(true, Ordering::Relaxed);
                true
            }
            Err(_) => {
                URING_ON.store(false, Ordering::Relaxed);
                false
            }
        })
    }

    impl Ring {
        fn open() -> std::io::Result<Self> {
            let mut params = io_uring_params::default();
            #[allow(unsafe_code)]
            let fd = unsafe { io_uring_setup(ENTRIES, &mut params) }?;
            let sq_sz = params.sq_off.array as usize + params.sq_entries as usize * 4;
            let cq_sz = params.cq_off.cqes as usize
                + params.cq_entries as usize * std::mem::size_of::<io_uring_cqe>();
            let sqes_sz = params.sq_entries as usize * std::mem::size_of::<io_uring_sqe>();
            let single = params.features.contains(IoringFeatureFlags::SINGLE_MMAP);
            let sq_map_len = if single { sq_sz.max(cq_sz) } else { sq_sz };
            #[allow(unsafe_code)]
            let sq_ptr = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    sq_map_len,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::SHARED | MapFlags::POPULATE,
                    fd.as_fd(),
                    IORING_OFF_SQ_RING,
                )
            }?;
            let sq = Map {
                ptr: sq_ptr,
                len: sq_map_len,
            };
            let cq = if single {
                Map {
                    ptr: std::ptr::null_mut(),
                    len: 0,
                }
            } else {
                #[allow(unsafe_code)]
                let cq_ptr = unsafe {
                    mmap(
                        std::ptr::null_mut(),
                        cq_sz,
                        ProtFlags::READ | ProtFlags::WRITE,
                        MapFlags::SHARED | MapFlags::POPULATE,
                        fd.as_fd(),
                        IORING_OFF_CQ_RING,
                    )
                }?;
                Map {
                    ptr: cq_ptr,
                    len: cq_sz,
                }
            };
            #[allow(unsafe_code)]
            let sqe_map = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    sqes_sz,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::SHARED | MapFlags::POPULATE,
                    fd.as_fd(),
                    IORING_OFF_SQES,
                )
            }?;
            let sqes = Map {
                ptr: sqe_map,
                len: sqes_sz,
            };
            let cq_base = if single { sq.ptr } else { cq.ptr };
            #[allow(unsafe_code)]
            unsafe {
                Ok(Self {
                    sq_tail: sq.ptr.byte_add(params.sq_off.tail as usize) as *const AtomicU32,
                    sq_mask: *(sq.ptr.byte_add(params.sq_off.ring_mask as usize) as *const u32),
                    sq_array: sq.ptr.byte_add(params.sq_off.array as usize) as *mut u32,
                    cq_head: cq_base.byte_add(params.cq_off.head as usize) as *const AtomicU32,
                    cq_tail: cq_base.byte_add(params.cq_off.tail as usize) as *const AtomicU32,
                    cq_mask: *(cq_base.byte_add(params.cq_off.ring_mask as usize) as *const u32),
                    cqes: cq_base.byte_add(params.cq_off.cqes as usize) as *mut io_uring_cqe,
                    sqe_ptr: sqes.ptr as *mut io_uring_sqe,
                    fd,
                    sq,
                    cq,
                    sqes,
                })
            }
        }

        fn read_ranges(&mut self, file: &File, ranges: &[(u64, u64)]) -> bool {
            let mut bufs: Vec<Vec<u8>> = Vec::new();
            let mut submitted = 0u32;
            for &(off, len) in ranges {
                if len == 0 {
                    continue;
                }
                let mut at = off;
                let mut left = len;
                while left > 0 {
                    if submitted >= ENTRIES {
                        if !self.flush(submitted) {
                            return false;
                        }
                        submitted = 0;
                        bufs.clear();
                    }
                    let n = usize::try_from(left).unwrap_or(READ_CAP).clamp(1, READ_CAP);
                    bufs.push(vec![0u8; n]);
                    let buf = bufs.last_mut().expect("read buffer");
                    #[allow(unsafe_code)]
                    unsafe {
                        let tail = (*self.sq_tail).load(AtomOrd::Acquire);
                        let idx = tail & self.sq_mask;
                        let sqe = &mut *self.sqe_ptr.add(idx as usize);
                        *sqe = io_uring_sqe::default();
                        sqe.opcode = IoringOp::Read;
                        sqe.fd = file.as_raw_fd();
                        sqe.off_or_addr2.off = at;
                        sqe.addr_or_splice_off_in.addr =
                            rustix::io_uring::io_uring_ptr::new(buf.as_mut_ptr() as *mut _);
                        sqe.len.len = n as u32;
                        *self.sq_array.add(idx as usize) = idx;
                        (*self.sq_tail).store(tail.wrapping_add(1), AtomOrd::Release);
                    }
                    submitted += 1;
                    at = at.saturating_add(n as u64);
                    left -= n as u64;
                }
            }
            !(submitted > 0 && !self.flush(submitted))
        }

        fn flush(&mut self, n: u32) -> bool {
            #[allow(unsafe_code)]
            let entered =
                unsafe { io_uring_enter(self.fd.as_fd(), n, n, IoringEnterFlags::empty()) };
            if entered.is_err() {
                return false;
            }
            let mut left = n;
            while left > 0 {
                #[allow(unsafe_code)]
                unsafe {
                    let head = (*self.cq_head).load(AtomOrd::Acquire);
                    let tail = (*self.cq_tail).load(AtomOrd::Acquire);
                    if head == tail {
                        if io_uring_enter(self.fd.as_fd(), 0, 1, IoringEnterFlags::empty()).is_err()
                        {
                            return false;
                        }
                        continue;
                    }
                    let _cqe = &*self.cqes.add((head & self.cq_mask) as usize);
                    (*self.cq_head).store(head.wrapping_add(1), AtomOrd::Release);
                }
                left -= 1;
            }
            true
        }
    }

    impl Drop for Ring {
        fn drop(&mut self) {
            let _ = (&self.sq, &self.cq, &self.sqes);
        }
    }

    pub(super) fn read_ranges(file: &File, ranges: &[(u64, u64)]) -> bool {
        let mut g = RING.lock().unwrap_or_else(PoisonError::into_inner);
        match g.as_mut() {
            Some(r) => r.read_ranges(file, ranges),
            None => false,
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_flat {
    use super::*;
    use crate::mdbx::{Env, T};
    use std::fs::File;
    use std::path::Path;

    const PAGEHDRSZ: usize = 20;
    const NODESIZE: usize = 8;
    const NUM_METAS: u32 = 3;
    const P_BRANCH: u16 = 0x01;
    const P_LEAF: u16 = 0x02;
    const P_LARGE: u16 = 0x04;
    const N_BIG: u8 = 0x01;
    const N_TREE: u8 = 0x02;
    const N_DUP: u8 = 0x04;
    const TREE_T: usize = 48;
    const MAX_HEIGHT: usize = 32;
    /// `MDBX_DATA_MAGIC` of libmdbx 0.13 (`(MAGIC << 8) + PNL_ASCENDING * 64 + VERSION`).
    const DATA_MAGIC: u64 = (0x0059_659D_BDEF_4C11 << 8) + 3;

    pub(super) fn prefetch(env: &Env, keys: &[(T, &[u8])]) -> bool {
        if keys.is_empty() {
            return false;
        }
        let Ok(page) = env.page_size() else {
            return false;
        };
        if page < 256 || !page.is_power_of_two() {
            return false;
        }
        let Some(map) = Map::open(env.path(), page) else {
            return false;
        };
        let Some(main_root) = map.main_root() else {
            return false;
        };
        let packed = env.hs_packed();
        let mut hinted = 0u64;
        let mut pages = Vec::new();
        let mut account_root = None;
        let mut storage_root = None;
        let mut bytecode_root = None;
        for &(t, key) in keys {
            let (name, root_slot) = match t {
                T::HashedAccounts => (b"HashedAccounts".as_slice(), &mut account_root),
                T::HashedStorages => (b"HashedStorages".as_slice(), &mut storage_root),
                T::Bytecodes => (b"Bytecodes".as_slice(), &mut bytecode_root),
                _ => continue,
            };
            if root_slot.is_none() {
                *root_slot = map.named_root(main_root, name);
            }
            let Some(root) = *root_slot else {
                continue;
            };
            let walk_key = walk_key_for(t, key, packed, &map, root);
            if map.prefetch_key(root, walk_key, &mut hinted, &mut pages) {
                continue;
            }
        }
        if hinted > 0 && io_uring_active() {
            let ranges: Vec<(u64, u64)> = pages
                .iter()
                .map(|&pg| (u64::from(pg) * map.page as u64, map.page as u64))
                .collect();
            prefetch_file_ranges(&map.file, &ranges);
        }
        hinted > 0
    }

    fn walk_key_for<'a>(t: T, key: &'a [u8], packed: bool, map: &Map, root: u32) -> &'a [u8] {
        if t != T::HashedStorages {
            return key;
        }
        if packed || key.len() != 64 {
            return key;
        }
        // DUP_SORT stores the account hash as the key; a unique-key legacy table
        // stores the 64-byte pair. Prefer the 32-byte prefix when the root leaf
        // holds 32-byte keys.
        if map.leaf_key_len(root) == Some(32) {
            &key[..32]
        } else {
            key
        }
    }

    struct Map {
        file: File,
        map: memmap2::Mmap,
        page: usize,
        file_pages: u32,
    }

    impl Map {
        fn open(env_dir: &Path, page: usize) -> Option<Self> {
            let dat = env_dir.join("mdbx.dat");
            let file = File::open(&dat).ok()?;
            #[allow(unsafe_code)]
            // SAFETY: `mdbx.dat` is the environment file. This mapping is
            // read-only and lives only for the prefetch walk, so a later
            // WriteMap remap of the environment cannot dangle these slices.
            let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
            if map.is_empty() {
                return None;
            }
            let file_pages = u32::try_from(map.len() / page).unwrap_or(u32::MAX);
            Some(Self {
                file,
                map,
                page,
                file_pages,
            })
        }

        fn page(&self, pgno: u32) -> Option<&[u8]> {
            if pgno >= self.file_pages {
                return None;
            }
            let off = usize::try_from(pgno).ok()?.checked_mul(self.page)?;
            self.map.get(off..off.checked_add(self.page)?)
        }

        fn hint_page(&self, pgno: u32) -> bool {
            if pgno >= self.file_pages {
                return false;
            }
            let Some(off) = usize::try_from(pgno)
                .ok()
                .and_then(|p| p.checked_mul(self.page))
            else {
                return false;
            };
            willneed_range(&self.map, off, self.page)
        }

        fn main_root(&self) -> Option<u32> {
            let mut best: Option<(u64, u32)> = None;
            for pg in 0..NUM_METAS {
                let Some(page) = self.page(pg) else {
                    continue;
                };
                if page.len() < PAGEHDRSZ + 40 + TREE_T * 2 {
                    continue;
                }
                let meta = &page[PAGEHDRSZ..];
                let magic = u64::from_le_bytes(meta[0..8].try_into().ok()?);
                if magic != DATA_MAGIC && magic != ((0x0059_659D_BDEF_4C11 << 8) + 2) {
                    continue;
                }
                if meta[19] != 0 {
                    // extra_pagehdr: this walker only knows the 20-byte header.
                    return None;
                }
                let txnid = u64::from_le_bytes(meta[8..16].try_into().ok()?);
                // gc tree at meta+40, main tree follows.
                let main = 40 + TREE_T;
                if meta.len() < main + TREE_T {
                    continue;
                }
                let root = u32::from_le_bytes(meta[main + 8..main + 12].try_into().ok()?);
                if root < NUM_METAS {
                    continue;
                }
                if best.is_none_or(|(t, _)| txnid >= t) {
                    best = Some((txnid, root));
                }
            }
            best.map(|(_, r)| r)
        }

        fn named_root(&self, main_root: u32, name: &[u8]) -> Option<u32> {
            let leaf = self.find_leaf(main_root, name)?;
            let page = self.page(leaf)?;
            let n = page_numkeys(page)?;
            for i in 0..n {
                let node = page_node(page, i)?;
                let k = node_key(page, node)?;
                if k == name {
                    let flags = node_flags(page, node)?;
                    if flags & N_TREE == 0 {
                        return None;
                    }
                    let data = node_data(page, node)?;
                    if data.len() < TREE_T {
                        return None;
                    }
                    return Some(u32::from_le_bytes(data[8..12].try_into().ok()?));
                }
            }
            None
        }

        fn leaf_key_len(&self, root: u32) -> Option<usize> {
            let leaf = self.find_leaf(root, &[])?;
            let page = self.page(leaf)?;
            if page_numkeys(page)? == 0 {
                return None;
            }
            let node = page_node(page, 0)?;
            node_ksize(page, node)
        }

        fn find_leaf(&self, root: u32, key: &[u8]) -> Option<u32> {
            let mut pg = root;
            for _ in 0..MAX_HEIGHT {
                let _ = self.hint_page(pg);
                let page = self.page(pg)?;
                let flags = page_flags(page)?;
                if flags & P_LEAF != 0 {
                    return Some(pg);
                }
                if flags & P_BRANCH == 0 {
                    return None;
                }
                pg = branch_child(page, key)?;
            }
            None
        }

        fn prefetch_key(
            &self,
            root: u32,
            key: &[u8],
            hinted: &mut u64,
            pages: &mut Vec<u32>,
        ) -> bool {
            let mut pg = root;
            for _ in 0..MAX_HEIGHT {
                if self.hint_page(pg) {
                    *hinted += 1;
                    pages.push(pg);
                }
                let Some(page) = self.page(pg) else {
                    return false;
                };
                let Some(flags) = page_flags(page) else {
                    return false;
                };
                if flags & P_LEAF != 0 {
                    self.prefetch_leaf_overflow(page, key, hinted, pages);
                    return true;
                }
                if flags & P_BRANCH == 0 {
                    return false;
                }
                let Some(child) = branch_child(page, key) else {
                    return false;
                };
                pg = child;
            }
            false
        }

        fn prefetch_leaf_overflow(
            &self,
            page: &[u8],
            key: &[u8],
            hinted: &mut u64,
            pages: &mut Vec<u32>,
        ) {
            let Some(n) = page_numkeys(page) else {
                return;
            };
            for i in 0..n {
                let Some(node) = page_node(page, i) else {
                    return;
                };
                let Some(k) = node_key(page, node) else {
                    return;
                };
                if k != key && !(key.len() == 32 && k == key) {
                    continue;
                }
                let Some(flags) = node_flags(page, node) else {
                    return;
                };
                if flags & N_BIG != 0 {
                    if let Some(data) = node_data(page, node) {
                        if data.len() >= 4 {
                            let ov = u32::from_le_bytes(data[..4].try_into().unwrap_or([0; 4]));
                            if self.hint_page(ov) {
                                *hinted += 1;
                                pages.push(ov);
                            }
                            if let Some(op) = self.page(ov) {
                                if page_flags(op).is_some_and(|f| f & P_LARGE != 0) {
                                    let extra =
                                        u32::from_le_bytes(op[12..16].try_into().unwrap_or([0; 4]));
                                    for p in 1..extra.min(1024) {
                                        let ovp = ov.saturating_add(p);
                                        if self.hint_page(ovp) {
                                            *hinted += 1;
                                            pages.push(ovp);
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if flags & N_TREE != 0 {
                    if let Some(data) = node_data(page, node) {
                        if data.len() >= 12 {
                            let nested =
                                u32::from_le_bytes(data[8..12].try_into().unwrap_or([0; 4]));
                            let _ = self.prefetch_key(nested, &[], hinted, pages);
                        }
                    }
                } else if flags & N_DUP != 0 {
                    // sub-page lives on this leaf; already hinted
                }
                return;
            }
        }
    }

    fn page_flags(page: &[u8]) -> Option<u16> {
        Some(u16::from_le_bytes(page.get(10..12)?.try_into().ok()?))
    }

    fn page_lower(page: &[u8]) -> Option<u16> {
        Some(u16::from_le_bytes(page.get(12..14)?.try_into().ok()?))
    }

    fn page_numkeys(page: &[u8]) -> Option<usize> {
        Some(usize::from(page_lower(page)? >> 1))
    }

    fn page_node(page: &[u8], i: usize) -> Option<usize> {
        let n = page_numkeys(page)?;
        if i >= n {
            return None;
        }
        let at = PAGEHDRSZ + i * 2;
        let off = u16::from_le_bytes(page.get(at..at + 2)?.try_into().ok()?);
        let node = PAGEHDRSZ + usize::from(off);
        if node + NODESIZE > page.len() {
            return None;
        }
        Some(node)
    }

    fn node_ksize(page: &[u8], node: usize) -> Option<usize> {
        Some(usize::from(u16::from_le_bytes(
            page.get(node + 6..node + 8)?.try_into().ok()?,
        )))
    }

    fn node_flags(page: &[u8], node: usize) -> Option<u8> {
        page.get(node + 4).copied()
    }

    fn node_key(page: &[u8], node: usize) -> Option<&[u8]> {
        let ks = node_ksize(page, node)?;
        page.get(node + NODESIZE..node + NODESIZE + ks)
    }

    fn node_dsize(page: &[u8], node: usize) -> Option<usize> {
        Some(u32::from_le_bytes(page.get(node..node + 4)?.try_into().ok()?) as usize)
    }

    fn node_data(page: &[u8], node: usize) -> Option<&[u8]> {
        let ks = node_ksize(page, node)?;
        let ds = node_dsize(page, node)?;
        let at = node + NODESIZE + ks;
        page.get(at..at + ds)
    }

    fn node_pgno(page: &[u8], node: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            page.get(node..node + 4)?.try_into().ok()?,
        ))
    }

    fn cmp_lexical(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
        let n = a.len().min(b.len());
        match a[..n].cmp(&b[..n]) {
            std::cmp::Ordering::Equal => a.len().cmp(&b.len()),
            o => o,
        }
    }

    fn branch_child(page: &[u8], key: &[u8]) -> Option<u32> {
        let n = page_numkeys(page)?;
        if n == 0 {
            return None;
        }
        let mut idx = 0usize;
        for i in 1..n {
            let node = page_node(page, i)?;
            let k = node_key(page, node)?;
            if cmp_lexical(k, key) == std::cmp::Ordering::Greater {
                break;
            }
            idx = i;
        }
        let node = page_node(page, idx)?;
        node_pgno(page, node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn locked() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[test]
    fn aligned_bounds_refuses_empty_overflow_and_oob() {
        let _g = locked();
        let page = page_bytes();
        assert_eq!(aligned_bounds(page * 2, 0, 0), None);
        assert_eq!(aligned_bounds(page * 2, page * 2, 1), None);
        assert_eq!(aligned_bounds(page * 2, page, page + 1), None);
        assert_eq!(aligned_bounds(usize::MAX, usize::MAX - 1, 8), None);
        let (start, len) = aligned_bounds(page * 2, 1, 8).expect("in range");
        assert_eq!(start, 0);
        assert!(len >= 9);
        assert_eq!(start % page, 0);
    }

    #[test]
    fn willneed_range_refuses_a_slice_past_the_mapping() {
        let _g = locked();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pages");
        std::fs::write(&path, vec![0u8; page_bytes()]).unwrap();
        let f = File::open(&path).unwrap();
        #[allow(unsafe_code)]
        // SAFETY: the file is a private temp file held open for the mapping.
        let map = unsafe { memmap2::Mmap::map(&f) }.unwrap();
        assert!(!willneed_range(&map, page_bytes(), 1));
        assert!(!willneed_range(&map, 0, page_bytes() + 1));
        assert!(!willneed_slice(&[]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_willneed_on_an_anonymous_page_does_not_fault_the_process() {
        let _g = locked();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pages");
        std::fs::write(&path, vec![7u8; page_bytes() * 2]).unwrap();
        let f = File::open(&path).unwrap();
        #[allow(unsafe_code)]
        // SAFETY: the file is a private temp file held open for the mapping.
        let map = unsafe { memmap2::Mmap::map(&f) }.unwrap();
        let before = hints();
        assert!(willneed_slice(&map));
        assert!(hints() > before);
        assert_eq!(map[0], 7);
        let unaligned = vec![7u8; page_bytes() * 2];
        if !(unaligned.as_ptr() as usize).is_multiple_of(page_bytes()) {
            assert!(!willneed_slice(&unaligned));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prefetch_flat_finds_hashed_account_pages() {
        let _g = locked();
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = crate::mdbx::T::ALL.iter().map(|t| t.name()).collect();
        let env = crate::mdbx::Env::open(dir.path(), &names).unwrap();
        let key = [0x11u8; 32];
        let tx = env.write().unwrap();
        tx.put(crate::mdbx::T::HashedAccounts, &key, &[1, 2, 3])
            .unwrap();
        tx.commit().unwrap();
        let before = hints();
        assert!(
            prefetch_flat(&env, &[(crate::mdbx::T::HashedAccounts, &key)]),
            "the Linux walker hints the pages of a stored account"
        );
        assert!(hints() > before);
        let rd = env.read().unwrap();
        assert_eq!(
            rd.get(crate::mdbx::T::HashedAccounts, &key)
                .unwrap()
                .as_deref(),
            Some(&[1, 2, 3][..])
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn io_uring_flag_falls_back_or_opens_without_changing_file_bytes() {
        let _g = locked();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chunk");
        std::fs::write(&path, vec![9u8; page_bytes() * 3]).unwrap();
        let f = File::open(&path).unwrap();
        set_io_uring(true);
        let before = hints();
        prefetch_file_ranges(&f, &[(0, page_bytes() as u64), (page_bytes() as u64, 16)]);
        assert!(
            hints() > before,
            "io_uring or the fadvise fallback hints the file ranges"
        );
        set_io_uring(false);
        let got = std::fs::read(&path).unwrap();
        assert_eq!(got[0], 9);
        assert_eq!(got.len(), page_bytes() * 3);
    }
}
