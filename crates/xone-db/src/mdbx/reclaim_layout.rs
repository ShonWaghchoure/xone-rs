//! Read-only page inventory used to choose rows for in-place reclamation.
//! The inventory only selects rows; every rewrite goes through a database transaction.
use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt;

pub type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const INVALID: usize = u32::MAX as usize;
pub const UNKNOWN: u8 = 0;
pub const LIVE: u8 = 1;
pub const FREE: u8 = 2;
pub const GC: u8 = 3;
pub const META: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Op {
    pub table: usize, // 0 = main database; n = tables[n-1]
    pub key: Vec<u8>,
    pub dup: Option<Vec<u8>>,
    pub page: usize,
    pub pages: usize,
    // Rewrite only the containing tree page, preserving a large value stored elsewhere.
    pub tree_touch: bool,
}

pub struct Layout {
    pub ps: usize,
    pub next: usize,
    pub txn: u64,
    pub state: Vec<u8>,
    pub start: Vec<u32>,
    pub len: Vec<u32>,
    pub tables: Vec<(String, u16)>,
    owner: Vec<u16>,
    nested: BTreeMap<usize, Vec<u8>>,
    large: BTreeMap<usize, (usize, usize)>, // large page -> (leaf page, node index)
    main: usize,
}

#[derive(Clone, Copy)]
struct Node {
    flags: u8,
    size: usize,
    key: usize,
    ksize: usize,
    data: usize,
}

fn need(ok: bool, msg: &str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(msg.to_owned().into())
    }
}
fn u16at(b: &[u8], o: usize) -> R<usize> {
    Ok(u16::from_le_bytes(bytes(b, o, 2)?.try_into()?) as usize)
}
fn u32at(b: &[u8], o: usize) -> R<usize> {
    Ok(u32::from_le_bytes(bytes(b, o, 4)?.try_into()?) as usize)
}
fn u64at(b: &[u8], o: usize) -> R<u64> {
    Ok(u64::from_le_bytes(bytes(b, o, 8)?.try_into()?))
}
fn bytes(b: &[u8], o: usize, n: usize) -> R<&[u8]> {
    let e = o.checked_add(n).ok_or("overflow")?;
    Ok(b.get(o..e).ok_or("out of bounds database read")?)
}

/// Resident scan pages released once this many bytes have been read from the mapping.
const SCAN_RELEASE_BYTES: usize = 16 << 20;

pub struct Scan {
    map: memmap2::Mmap,
    pub l: Layout,
    deadline: Option<std::time::Instant>,
    reads_since_release: Cell<usize>,
    /// Inclusive page span read since the last release. `usize::MAX` means none.
    span_lo: Cell<usize>,
    span_hi: Cell<usize>,
    /// Byte ranges this scan advised away. Recorded on the scan itself so parallel tests
    /// do not share a counter.
    #[cfg(test)]
    released: RefCell<Vec<(usize, usize)>>,
}

const T_GC: u16 = u16::MAX;
type WalkStack = Vec<(usize, u16, Option<std::rc::Rc<Vec<u8>>>)>;

impl Scan {
    fn pg(&self, p: usize) -> R<&[u8]> {
        need(p < self.l.next, "page out of range")?;
        self.reads_since_release
            .set(self.reads_since_release.get().saturating_add(self.l.ps));
        if p < self.span_lo.get() {
            self.span_lo.set(p);
        }
        if p > self.span_hi.get() {
            self.span_hi.set(p);
        }
        bytes(&self.map, p * self.l.ps, self.l.ps)
    }

    /// Drops the mapping pages read since the last release. Call only when no page slice is
    /// borrowed: `MADV_DONTNEED` unmaps those pages, and the next read faults the same file
    /// bytes back in. The OS page cache is left in place.
    pub fn release_resident_pages(&self) {
        let lo = self.span_lo.get();
        let hi = self.span_hi.get();
        self.reads_since_release.set(0);
        self.span_lo.set(usize::MAX);
        self.span_hi.set(0);
        if lo == usize::MAX || hi < lo {
            return;
        }
        let start = lo.saturating_mul(self.l.ps);
        let end = hi.saturating_add(1).saturating_mul(self.l.ps);
        if let Some(range) = advise_scan_dontneed(&self.map, start, end) {
            #[cfg(test)]
            self.released.borrow_mut().push(range);
            #[cfg(not(test))]
            let _ = range;
        }
    }

    fn release_if_due(&self) {
        if self.reads_since_release.get() >= SCAN_RELEASE_BYTES {
            self.release_resident_pages();
        }
    }

    /// Byte ranges this scan has advised away, as offsets into the mapping.
    #[cfg(test)]
    pub fn released_ranges(&self) -> Vec<(usize, usize)> {
        self.released.borrow().clone()
    }

    /// Length of this scan's mapping, in bytes.
    #[cfg(test)]
    pub fn mapping_len(&self) -> usize {
        self.map.len()
    }
    fn nodes(&self, p: usize) -> R<Vec<Node>> {
        let b = self.pg(p)?;
        let n = u16at(b, 12)? >> 1;
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let o = 20 + u16at(b, 20 + 2 * i)?;
            let size = u32at(b, o)?;
            let flags = bytes(b, o + 4, 1)?[0];
            let ksize = u16at(b, o + 6)?;
            bytes(b, o + 8, ksize)?;
            out.push(Node {
                flags,
                size,
                key: o + 8,
                ksize,
                data: o + 8 + ksize,
            });
        }
        Ok(out)
    }
    fn key(&self, p: usize, n: Node) -> R<Vec<u8>> {
        Ok(bytes(self.pg(p)?, n.key, n.ksize)?.to_vec())
    }
    fn leaf(&self, mut p: usize) -> R<usize> {
        for _ in 0..64 {
            let f = u16at(self.pg(p)?, 10)?;
            if f & 1 != 0 {
                p = self.nodes(p)?.first().ok_or("empty branch")?.size;
            } else {
                return Ok(p);
            }
        }
        Err("tree too deep".into())
    }
    fn mark(&mut self, p: usize, n: usize, s: u8, t: u16) -> R<()> {
        need(n > 0 && p >= 3 && p + n <= self.l.next, "invalid page span")?;
        for q in p..p + n {
            if self.l.state[q] != UNKNOWN {
                return Err(format!("page {} referenced more than once", q).into());
            }
            self.l.state[q] = s;
            self.l.start[q] = p as u32;
            self.l.owner[q] = t;
        }
        self.l.len[p] = n as u32;
        Ok(())
    }

    pub fn op(&self, p: usize) -> R<Option<Op>> {
        if p >= self.l.next {
            return Ok(None);
        }
        let st = self.l.start[p] as usize;
        if self.l.state[st] != LIVE {
            return Ok(None);
        }
        let pages = self.l.len[st] as usize;
        if let Some(&(leaf, idx)) = self.l.large.get(&st) {
            let n = *self.nodes(leaf)?.get(idx).ok_or("bad large node index")?;
            return Ok(Some(Op {
                table: self.l.owner[st] as usize,
                key: self.key(leaf, n)?,
                dup: None,
                page: st,
                pages,
                tree_touch: false,
            }));
        }
        let leaf = self.leaf(st)?;
        let b = self.pg(leaf)?;
        let f = u16at(b, 10)?;
        let t = self.l.owner[leaf];
        if let Some(outer) = self.l.nested.get(&leaf) {
            let dup = if f & 0x20 != 0 {
                let ks = u16at(b, 8)?;
                need(ks > 0, "bad fixed duplicate size")?;
                bytes(b, 20, ks)?.to_vec()
            } else {
                let ns = self.nodes(leaf)?;
                match ns.first() {
                    Some(n) => self.key(leaf, *n)?,
                    None => return Ok(None),
                }
            };
            return Ok(Some(Op {
                table: t as usize,
                key: outer.clone(),
                dup: Some(dup),
                page: st,
                pages,
                tree_touch: true,
            }));
        }
        let mut ns = self.nodes(leaf)?;
        // Moving a tree page should not relocate a large value that is already below the cutoff.
        ns.sort_by_key(|n| n.flags & 1 != 0);
        for n in ns {
            let key = self.key(leaf, n)?;
            if t == 0 && n.flags & 2 != 0 {
                // Changing any row of a named table rewrites its descriptor in the main database.
                let root = u32at(b, n.data + 8)?;
                if root != INVALID {
                    if let Some(mut op) = self.op(self.leaf(root)?)? {
                        op.page = st;
                        op.pages = pages;
                        op.tree_touch = true;
                        return Ok(Some(op));
                    }
                }
                continue;
            }
            let dup = if n.flags & 4 != 0 {
                if n.flags & 2 != 0 {
                    let root = u32at(b, n.data + 8)?;
                    if root == INVALID {
                        continue;
                    }
                    match self.op(self.leaf(root)?)? {
                        Some(o) => o.dup,
                        None => continue,
                    }
                } else {
                    let sub = bytes(b, n.data, n.size)?;
                    let sf = u16at(sub, 10)?;
                    if sf & 0x20 != 0 {
                        let ks = u16at(sub, 8)?;
                        need(ks > 0, "bad fixed duplicate size")?;
                        Some(bytes(sub, 20, ks)?.to_vec())
                    } else {
                        let o = 20 + u16at(sub, 20)?;
                        Some(bytes(sub, o + 8, u16at(sub, o + 6)?)?.to_vec())
                    }
                }
            } else {
                None
            };
            return Ok(Some(Op {
                table: t as usize,
                key,
                dup,
                page: st,
                pages,
                tree_touch: true,
            }));
        }
        Ok(None)
    }

    /// One operation per live object intersecting [a, b).
    pub fn ops(&self, a: usize, b: usize) -> R<Vec<Op>> {
        let mut out = Vec::new();
        let mut last = INVALID;
        for p in a..b.min(self.l.next) {
            if self.l.state[p] != LIVE {
                continue;
            }
            let st = self.l.start[p] as usize;
            if st == last {
                continue;
            }
            last = st;
            if let Some(op) = self.op(st)? {
                out.push(op);
            } else {
                return Err(format!("no relocation operation for page {}", st).into());
            }
            // `op` has copied the key out, so no page slice is live.
            self.release_if_due();
        }
        Ok(out)
    }

    fn walk(&mut self, root: usize) -> R<()> {
        let mut stack: WalkStack = Vec::new();
        if root != INVALID {
            stack.push((root, 0, None));
        }
        self.walk_stack(&mut stack)
    }

    fn walk_gc(&mut self, root: usize) -> R<()> {
        let mut stack = Vec::new();
        if root != INVALID {
            stack.push((root, T_GC, None));
        }
        self.walk_stack(&mut stack)
    }

    fn walk_stack(&mut self, stack: &mut WalkStack) -> R<()> {
        while let Some((p, t, outer)) = stack.pop() {
            if self
                .deadline
                .is_some_and(|d| std::time::Instant::now() >= d)
            {
                return Err("reclamation time limit reached during page scan".into());
            }
            let (flags, num) = {
                let b = self.pg(p)?;
                (u16at(b, 10)?, u32at(b, 16)?)
            };
            need(num == p, "page number mismatch")?;
            let is_gc = t == T_GC;
            self.mark(p, 1, if is_gc { GC } else { LIVE }, t)?;
            if let Some(o) = &outer {
                self.l.nested.insert(p, (**o).clone());
            }
            need(flags & 3 != 0, "unexpected page type")?;
            let nodes = if flags & 0x20 != 0 && flags & 1 == 0 {
                Vec::new()
            } else {
                self.nodes(p)?
            };
            for (idx, n) in nodes.into_iter().enumerate() {
                if flags & 1 != 0 {
                    stack.push((n.size, t, outer.clone()));
                    continue;
                }
                let ps = self.l.ps;
                if n.flags & 1 != 0 {
                    let lp = u32at(&self.map, p * ps + n.data)?;
                    let lb = self.pg(lp)?;
                    need(
                        u16at(lb, 10)? & 4 != 0 && u32at(lb, 16)? == lp,
                        "bad large page",
                    )?;
                    let cnt = u32at(lb, 12)?;
                    self.mark(lp, cnt, if is_gc { GC } else { LIVE }, t)?;
                    if !is_gc {
                        self.l.large.insert(lp, (p, idx));
                    }
                }
                if is_gc {
                    let d = if n.flags & 1 != 0 {
                        u32at(&self.map, p * ps + n.data)? * ps + 20
                    } else {
                        p * ps + n.data
                    };
                    let cnt = u32at(&self.map, d)?;
                    need(n.size >= 4 + cnt * 4, "bad free list")?;
                    for i in 0..cnt {
                        let q = u32at(&self.map, d + 4 + i * 4)?;
                        self.mark(q, 1, FREE, T_GC)?;
                    }
                } else if n.flags & 2 != 0 {
                    let root = u32at(&self.map, p * ps + n.data + 8)?;
                    let key = self.key(p, n)?;
                    if t == 0 {
                        let tf = u16at(&self.map, p * ps + n.data)? as u16;
                        self.l.tables.push((String::from_utf8(key)?, tf));
                        let id = self.l.tables.len();
                        need(id < T_GC as usize, "too many tables")?;
                        if root != INVALID {
                            stack.push((root, id as u16, None));
                        }
                    } else if root != INVALID {
                        stack.push((root, t, Some(std::rc::Rc::new(key))));
                    }
                }
            }
            // Page slices from this step are gone; drop pages already walked.
            self.release_if_due();
        }
        Ok(())
    }
}

impl Layout {
    fn canonicalize_tables(&mut self) -> R<()> {
        let mut sorted = self.tables.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        need(
            !sorted.windows(2).any(|w| w[0].0 == w[1].0),
            "duplicate table in page inventory",
        )?;
        let mut remap = vec![0u16];
        for (name, _) in &self.tables {
            let i = sorted
                .binary_search_by(|(n, _)| n.cmp(name))
                .map_err(|_| "unknown table in page inventory")?;
            remap.push((i + 1) as u16);
        }
        for t in &mut self.owner {
            if *t != T_GC {
                *t = *remap
                    .get(*t as usize)
                    .ok_or("unknown table in page inventory")?;
            }
        }
        self.tables = sorted;
        Ok(())
    }
    pub fn live(&self) -> usize {
        self.state.iter().filter(|&&s| s != FREE).count()
    }
    pub fn live_range(&self, a: usize, b: usize) -> usize {
        self.state[a.min(self.next)..b.min(self.next)]
            .iter()
            .filter(|&&s| s != FREE)
            .count()
    }
    pub fn free_runs(&self, limit: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut i = 3;
        let limit = limit.min(self.next);
        while i < limit {
            if self.state[i] == FREE {
                let a = i;
                while i < limit && self.state[i] == FREE {
                    i += 1;
                }
                out.push((a, i - a));
            } else {
                i += 1;
            }
        }
        out
    }
    /// Lowest-cost window entirely below limit in which to place a contiguous value.
    pub fn window(&self, width: usize, limit: usize) -> Option<(usize, usize)> {
        let limit = limit.min(self.next);
        if width == 0 || limit < 3 + width {
            return None;
        }
        let cost = |i: usize| -> usize {
            match self.state[i] {
                FREE => 0,
                LIVE => 1,
                _ => 1000,
            }
        };
        let mut c: usize = (3..3 + width).map(cost).sum();
        let mut best = (3, c);
        for i in 4..=limit - width {
            c = c + cost(i + width - 1) - cost(i - 1);
            if c < best.1 {
                best = (i, c);
            }
            if best.1 == 0 {
                break;
            }
        }
        Some(best)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub ps: usize,
    pub txn: u64,
    pub next: usize,
    pub gc: usize,
    pub main: usize,
    pub grow: usize,
    pub shrink: usize,
    pub lower: usize,
    pub upper: usize,
}

fn pv(v: usize) -> usize {
    if (v & 0x8001) != 0x8001 {
        v
    } else if v == 65535 {
        65536
    } else {
        let m = (v >> 1) & 2047;
        let e = (v >> 12) & 7;
        32768 + ((m + 1) << (e + 8))
    }
}

/// Reads the newest committed metadata without mapping or changing the file.
pub fn meta(file: &File) -> R<Meta> {
    need(
        cfg!(target_endian = "little"),
        "unsupported database byte order",
    )?;
    let size = file.metadata()?.len() as usize;
    let mut head = [0u8; 128];
    file.read_exact_at(&mut head, 0)?;
    let ps = u32at(&head, 20 + 40 + 4)?;
    need(
        ps.is_power_of_two() && (4096..=65536).contains(&ps) && size >= 3 * ps,
        "unsupported page size",
    )?;
    let magic = (0x59659DBDEF4C11u64 << 8) + 3;
    let mut best: Option<Meta> = None;
    for i in 0..3 {
        let mut m = [0u8; 184];
        file.read_exact_at(&mut m, (i * ps + 20) as u64)?;
        need(u64at(&m, 0)? == magic, "unsupported database format")?;
        need(
            bytes(&m, 16, 4)? == [0, 0, 0, 0],
            "unsupported database metadata",
        )?;
        let a = u64at(&m, 8)?;
        let b = u64at(&m, 176)?;
        if a != b || best.is_some_and(|x| x.txn >= a) {
            continue;
        }
        let next = u32at(&m, 36)?;
        best = Some(Meta {
            ps,
            txn: a,
            next,
            gc: u32at(&m, 40 + 8)?,
            main: u32at(&m, 88 + 8)?,
            grow: pv(u16at(&m, 20)?) * ps,
            shrink: pv(u16at(&m, 22)?) * ps,
            lower: u32at(&m, 24)? * ps,
            upper: u32at(&m, 28)? * ps,
        });
    }
    let best = best.ok_or("no committed meta page")?;
    // Older metadata may describe a file that has since shrunk; only the newest counts.
    need(
        best.next >= 3 && best.next.checked_mul(ps).is_some_and(|n| n <= size),
        "bad database geometry",
    )?;
    Ok(best)
}

pub fn scan(file: &File, deadline: Option<std::time::Instant>) -> R<Scan> {
    let m = meta(file)?;
    let (ps, next, txn, gc, main) = (m.ps, m.next, m.txn, m.gc, m.main);
    // SAFETY: the caller holds the datadir lock and this process alone owns the database;
    // no transaction writes or truncates it while this scan exists.
    #[allow(unsafe_code)]
    let map = unsafe { memmap2::MmapOptions::new().len(next * ps).map(file)? };
    let mut l = Layout {
        ps,
        next,
        txn,
        state: vec![UNKNOWN; next],
        start: vec![0; next],
        len: vec![0; next],
        tables: Vec::new(),
        owner: vec![0; next],
        nested: BTreeMap::new(),
        large: BTreeMap::new(),
        main,
    };
    for i in 0..3 {
        l.state[i] = META;
        l.start[i] = i as u32;
        l.len[i] = 1;
    }
    let mut s = Scan {
        map,
        l,
        deadline,
        reads_since_release: Cell::new(0),
        span_lo: Cell::new(usize::MAX),
        span_hi: Cell::new(0),
        #[cfg(test)]
        released: RefCell::new(Vec::new()),
    };
    s.walk_gc(gc)?;
    s.walk(main)?;
    need(!s.l.state.contains(&UNKNOWN), "unaccounted pages")?;
    // Operations retained from an earlier scan use table indices. The order in which the tree
    // is walked changes after rewrites, so number tables by name.
    s.l.canonicalize_tables()?;
    // The walk has read the live pages. Drop the range read since the last release so the
    // returned inventory does not keep those mapping pages resident.
    s.release_resident_pages();
    Ok(s)
}

/// Advises the kernel to drop clean resident pages of one byte range of a reclaim scan mapping.
/// Returns the page-aligned range that was advised. The OS page cache is not discarded.
fn advise_scan_dontneed(map: &memmap2::Mmap, start: usize, end: usize) -> Option<(usize, usize)> {
    const PAGE: usize = 4096;
    let len = map.len();
    if len == 0 || start >= len || end <= start {
        return None;
    }
    let start = (start / PAGE) * PAGE;
    let end = end.div_ceil(PAGE).saturating_mul(PAGE).min(len);
    if end <= start {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `map` is a live shared file mapping owned by the scan, `start` is page-aligned,
        // and the caller holds no slice into it. On Linux, `MADV_DONTNEED` on a shared file
        // mapping only drops clean pages; the next read faults the same bytes back in.
        #[allow(unsafe_code)]
        unsafe {
            let _ = rustix::mm::madvise(
                map.as_ptr()
                    .add(start)
                    .cast_mut()
                    .cast::<std::ffi::c_void>(),
                end - start,
                rustix::mm::Advice::LinuxDontNeed,
            );
        }
    }
    Some((start, end))
}

pub type SparseGroup = Vec<Vec<u8>>;

impl Scan {
    /// Keys of adjacent leaves whose inline rows fit together into fewer leaves.
    pub fn sparse_groups(&self, name: &str) -> R<Vec<(SparseGroup, usize)>> {
        let Some(index) = self.l.tables.iter().position(|(n, f)| n == name && *f == 0) else {
            return Ok(Vec::new());
        };
        let table = index + 1;
        let mut root = INVALID;
        let mut stack = if self.l.main == INVALID {
            Vec::new()
        } else {
            vec![self.l.main]
        };
        while let Some(p) = stack.pop() {
            let b = self.pg(p)?;
            let branch = u16at(b, 10)? & 1 != 0;
            for n in self.nodes(p)? {
                if branch {
                    stack.push(n.size);
                } else if n.flags & 2 != 0 && self.key(p, n)? == name.as_bytes() {
                    root = u32at(b, n.data + 8)?;
                }
            }
            self.release_if_due();
        }
        if root == INVALID {
            return Ok(Vec::new());
        }

        // Keep the parent so that only leaves under the same parent are combined.
        let mut leaves: Vec<(usize, usize)> = Vec::new();
        let mut pending = vec![(root, INVALID)];
        while let Some((p, parent)) = pending.pop() {
            if self
                .deadline
                .is_some_and(|d| std::time::Instant::now() >= d)
            {
                return Err("reclamation time limit reached during page scan".into());
            }
            let f = u16at(self.pg(p)?, 10)?;
            if f & 1 != 0 {
                for n in self.nodes(p)?.into_iter().rev() {
                    pending.push((n.size, p));
                }
            } else {
                leaves.push((p, parent));
            }
            self.release_if_due();
        }

        let capacity = self.l.ps - 20 - 32;
        let mut out = Vec::new();
        let mut i = 0;
        while i < leaves.len() {
            let (p, parent) = leaves[i];
            let describe = |q: usize| -> R<Option<Vec<usize>>> {
                if self.l.owner[q] as usize != table || self.l.nested.contains_key(&q) {
                    return Ok(None);
                }
                let b = self.pg(q)?;
                let f = u16at(b, 10)?;
                if f & 2 == 0 || f & 0x20 != 0 {
                    return Ok(None);
                }
                let mut sizes = Vec::new();
                for n in self.nodes(q)? {
                    if n.flags != 0 {
                        return Ok(None);
                    }
                    sizes.push((8 + n.ksize + n.size).div_ceil(2) * 2 + 2);
                }
                if sizes.is_empty() {
                    return Ok(None);
                }
                Ok(Some(sizes))
            };
            let Some(first) = describe(p)? else {
                i += 1;
                continue;
            };
            let mut bins = 1usize;
            let mut used = 0usize;
            let add = |sizes: &[usize], bins: &mut usize, used: &mut usize| {
                for &z in sizes {
                    if *used > 0 && *used + z > capacity {
                        *bins += 1;
                        *used = 0;
                    }
                    *used += z;
                }
            };
            add(&first, &mut bins, &mut used);
            let mut j = i + 1;
            let mut best = 0usize;
            let mut end = i + 1;
            while j < leaves.len() && j - i < 16 && leaves[j].1 == parent {
                let Some(next) = describe(leaves[j].0)? else {
                    break;
                };
                add(&next, &mut bins, &mut used);
                j += 1;
                let saved = (j - i).saturating_sub(bins);
                if saved > best {
                    best = saved;
                    end = j;
                }
            }
            if best > 0 {
                let mut keys = Vec::new();
                for &(q, _) in &leaves[i..end] {
                    for n in self.nodes(q)? {
                        keys.push(self.key(q, n)?);
                    }
                }
                out.push((keys, best));
                i = end;
            } else {
                i += 1;
            }
            self.release_if_due();
        }
        Ok(out)
    }
}
