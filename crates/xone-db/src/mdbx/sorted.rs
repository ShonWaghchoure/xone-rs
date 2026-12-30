//! Reusable cursor for reading prior state in ascending key order.
use super::{hspack, TransactionKind, Tx, R, T};
use std::borrow::Cow;

/// Forward steps tried before seeking again, so sparse reads do not walk the whole table.
const FORWARD_STEPS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Unknown,
    Plain,
    Packed,
    Dup,
    Fallback,
}

#[derive(Default)]
struct Row {
    key: Vec<u8>,
    val: Vec<u8>,
}

/// Reads accounts or storage with one cursor. The table must not be written while this reader
/// is alive; drop it before applying the staged changes.
pub struct SortedReader<'t, 'e, K: TransactionKind> {
    tx: &'t Tx<'e, K>,
    table: T,
    layout: Layout,
    cursor: Option<libmdbx::Cursor<'t, K>>,
    previous: Vec<u8>,
    valid: bool,
    /// First row whose key is at or above the previous key.
    upper: Option<Row>,
    /// Packed storage: the physical row immediately before the upper row, loaded when needed.
    before: Option<Option<Row>>,
    /// Decompressed values of the packed row last decoded, and whether that row is the upper one.
    decompressed: Option<(bool, Vec<u8>)>,
}

impl<'e, K: TransactionKind> Tx<'e, K> {
    /// A reader that opens its cursor on the first base-table read.
    pub fn sorted_reader<'t>(&'t self, table: T) -> SortedReader<'t, 'e, K> {
        SortedReader {
            tx: self,
            table,
            layout: Layout::Unknown,
            cursor: None,
            previous: Vec::new(),
            valid: false,
            upper: None,
            before: None,
            decompressed: None,
        }
    }
}

impl<K: TransactionKind> SortedReader<'_, '_, K> {
    /// The value of the key, as the ordinary point read returns it, including batch overlays.
    /// Ascending keys continue from the current cursor position; a descending key seeks again.
    pub fn get_with<X>(&mut self, key: &[u8], f: impl FnOnce(&[u8]) -> X) -> R<Option<X>> {
        let tx = self.tx;
        let mut f = Some(f);
        tx.with_ov(self.table.name(), |v| {
            let f = f.take().expect("read callback is called once");
            match v.and_then(|v| v.hit(key)) {
                Some(hit) => Ok(hit.map(f)),
                None => self.base(key, f),
            }
        })
    }

    fn fallback<X>(&mut self, key: &[u8], f: impl FnOnce(&[u8]) -> X) -> R<Option<X>> {
        self.valid = false;
        self.tx.base_get_with(self.table, key, f)
    }

    fn base<X>(&mut self, key: &[u8], f: impl FnOnce(&[u8]) -> X) -> R<Option<X>> {
        if self.layout == Layout::Unknown {
            if self.table != T::HashedAccounts && self.table != T::HashedStorages {
                self.layout = Layout::Fallback;
            } else {
                let tb = self.tx.table(self.table.name())?;
                self.layout = if self.tx.is_hs_packed(self.table) {
                    Layout::Packed
                } else if self.tx.dup_of(self.table, &tb)?.is_some() {
                    Layout::Dup
                } else {
                    Layout::Plain
                };
                self.cursor = Some(self.tx.tx.cursor(&tb)?);
            }
        }
        let supported = match self.layout {
            Layout::Plain => !key.is_empty(),
            Layout::Packed | Layout::Dup => key.len() == 64,
            Layout::Unknown | Layout::Fallback => false,
        };
        if !supported {
            return self.fallback(key, f);
        }
        let was_valid = self.valid;
        self.valid = false;
        let forward = was_valid && key >= self.previous.as_slice();
        if !self.position(key, forward)? {
            // An unexpected duplicate-sort row: keep the ordinary lookup behavior.
            self.layout = Layout::Fallback;
            self.cursor = None;
            return self.fallback(key, f);
        }

        if self.upper.as_ref().is_some_and(|row| row.key == key) {
            let row = self.upper.as_ref().expect("upper row");
            let out = if self.layout == Layout::Packed && hspack::is_bucket(&row.val) {
                hspack::read_cached(&row.key, &row.val, key, &mut self.decompressed, true, f)?
            } else {
                Some(f(&row.val))
            };
            self.remember(key);
            return Ok(out);
        }
        if self.layout != Layout::Packed {
            self.remember(key);
            return Ok(None);
        }

        if self.before.is_none() {
            let cur = self.cursor.as_mut().expect("opened cursor");
            let prev = if self.upper.is_some() {
                cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            } else {
                cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            };
            let prev = prev.map(|(k, v)| Row {
                key: k.into_owned(),
                val: v.into_owned(),
            });
            if let Some(upper) = &self.upper {
                if prev.is_some() {
                    cur.next::<(), ()>()?;
                } else {
                    cur.set_range::<(), ()>(&upper.key)?;
                }
            }
            self.before = Some(prev);
            self.decompressed = None;
        }
        let out = match self.before.as_ref().and_then(|b| b.as_ref()) {
            Some(p)
                if p.key.len() == 64 && p.key[..32] == key[..32] && hspack::is_bucket(&p.val) =>
            {
                hspack::read_cached(&p.key, &p.val, key, &mut self.decompressed, false, f)?
            }
            _ => None,
        };
        self.remember(key);
        Ok(out)
    }

    fn remember(&mut self, key: &[u8]) {
        self.previous.clear();
        self.previous.extend_from_slice(key);
        self.valid = true;
    }

    fn position(&mut self, key: &[u8], forward: bool) -> R<bool> {
        if forward {
            for step in 0..=FORWARD_STEPS {
                if !self
                    .upper
                    .as_ref()
                    .is_some_and(|row| row.key.as_slice() < key)
                {
                    return Ok(true);
                }
                if step == FORWARD_STEPS {
                    break;
                }
                let cur = self.cursor.as_mut().expect("opened cursor");
                let next = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
                let mut old = self.upper.take().expect("upper row");
                let mut new = if self.layout == Layout::Packed {
                    self.before.take().flatten().unwrap_or_default()
                } else {
                    std::mem::take(&mut old)
                };
                self.upper = match next {
                    Some((k, v)) => {
                        if !decode_row(self.layout, &k, &v, &mut new) {
                            return Ok(false);
                        }
                        Some(new)
                    }
                    None => None,
                };
                if self.layout == Layout::Packed {
                    self.before = Some(Some(old));
                    self.decompressed = None;
                }
            }
        }
        self.seek(key)
    }

    fn seek(&mut self, key: &[u8]) -> R<bool> {
        let cur = self.cursor.as_mut().expect("opened cursor");
        let mut row = self.upper.take().unwrap_or_default();
        self.before = None;
        self.decompressed = None;
        if self.layout == Layout::Dup {
            let (ha, hs) = key.split_at(32);
            if let Some(v) = cur.get_both_range::<Cow<'_, [u8]>>(ha, hs)? {
                if !decode_row(Layout::Dup, ha, &v, &mut row) {
                    return Ok(false);
                }
                self.upper = Some(row);
                return Ok(true);
            }
            let Some(end) = super::prefix_end(ha) else {
                return Ok(true);
            };
            if let Some((k, v)) = cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&end)? {
                if !decode_row(Layout::Dup, &k, &v, &mut row) {
                    return Ok(false);
                }
                self.upper = Some(row);
            }
            return Ok(true);
        }
        if let Some((k, v)) = cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(key)? {
            row.key.clear();
            row.key.extend_from_slice(&k);
            row.val.clear();
            row.val.extend_from_slice(&v);
            self.upper = Some(row);
        }
        Ok(true)
    }
}

fn decode_row(layout: Layout, k: &[u8], v: &[u8], row: &mut Row) -> bool {
    row.key.clear();
    row.val.clear();
    row.key.extend_from_slice(k);
    if layout == Layout::Dup {
        if k.len() != 32 || v.len() < 32 {
            return false;
        }
        row.key.extend_from_slice(&v[..32]);
        row.val.extend_from_slice(&v[32..]);
    } else {
        row.val.extend_from_slice(v);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::super::{Env, ReadAhead, TransactionKind, Tx, T};

    fn slot(a: u8, s: u8) -> Vec<u8> {
        let mut k = vec![a; 32];
        k.extend_from_slice(&[0; 31]);
        k.push(s);
        k
    }

    fn check<K: TransactionKind>(tx: &Tx<'_, K>) {
        let mut accounts: Vec<Vec<u8>> = [0u8, 1, 2, 3, 4, 8, 9, 20, 255]
            .iter()
            .map(|&a| vec![a; 32])
            .collect();
        let mut storage = Vec::new();
        for a in [0u8, 1, 2, 3, 4, 8, 9, 20, 255] {
            for s in 0..=40 {
                storage.push(slot(a, s));
            }
            storage.push(slot(a, 255));
        }
        for (t, keys) in [
            (T::HashedAccounts, &mut accounts),
            (T::HashedStorages, &mut storage),
        ] {
            let mut reader = tx.sorted_reader(t);
            for k in keys.iter() {
                let want = tx.get(t, k).unwrap();
                assert_eq!(reader.get_with(k, <[u8]>::to_vec).unwrap(), want);
                assert_eq!(reader.get_with(k, <[u8]>::to_vec).unwrap(), want);
            }
            // Backward reads and sparse forward reads.
            let mut reader = tx.sorted_reader(t);
            for k in keys.iter().rev() {
                assert_eq!(
                    reader.get_with(k, <[u8]>::to_vec).unwrap(),
                    tx.get(t, k).unwrap()
                );
            }
            let mut reader = tx.sorted_reader(t);
            for k in keys.iter().step_by(17) {
                assert_eq!(
                    reader.get_with(k, <[u8]>::to_vec).unwrap(),
                    tx.get(t, k).unwrap()
                );
            }
        }
    }

    #[test]
    fn sorted_reader_matches_point_reads_in_every_layout() {
        let names = [T::HashedAccounts.name(), T::HashedStorages.name()];
        for layout in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("chain.mdbx");
            let env = match layout {
                0 => Env::open_geometry_packed(
                    &path,
                    &names,
                    false,
                    Default::default(),
                    ReadAhead::default(),
                )
                .unwrap(),
                1 => Env::open_geometry_previous(
                    &path,
                    &names,
                    false,
                    Default::default(),
                    ReadAhead::default(),
                )
                .unwrap(),
                _ => {
                    use libmdbx::{Database, TableFlags, WriteMap};
                    let db = Database::<WriteMap>::open_with_options(
                        {
                            std::fs::create_dir_all(&path).unwrap();
                            &path
                        },
                        super::super::options(
                            super::super::SyncMode::Durable,
                            Default::default(),
                            Default::default(),
                        ),
                    )
                    .unwrap();
                    let tx = db.begin_rw_txn().unwrap();
                    tx.create_table(Some("HashedStorages"), TableFlags::default())
                        .unwrap();
                    tx.commit().unwrap();
                    drop(db);
                    Env::open_geometry(&path, &names, false, Default::default()).unwrap()
                }
            };
            {
                let rd = env.read().unwrap();
                check(&rd);
            }
            let tx = env.write().unwrap();
            for a in [1u8, 2, 3, 4, 8, 9, 255] {
                tx.put(T::HashedAccounts, &[a; 32], &[a, 1]).unwrap();
            }
            let mut rows = Vec::new();
            for a in [1u8, 2, 3, 255] {
                for s in (2u8..36).step_by(2) {
                    let value = if a == 2 { vec![s; 32] } else { vec![s] };
                    rows.push((slot(a, s), value));
                }
            }
            rows.push((slot(8, 10), vec![8]));
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            tx.put_ordered(T::HashedStorages, rows).unwrap();
            check(&tx);
            tx.commit().unwrap();
            check(&env.read().unwrap());

            env.begin_batch();
            let tx = env.write().unwrap();
            tx.put(T::HashedAccounts, &[1; 32], &[99]).unwrap();
            tx.del(T::HashedAccounts, &[2; 32]).unwrap();
            tx.put(T::HashedStorages, &slot(1, 2), &[77]).unwrap();
            tx.del(T::HashedStorages, &slot(2, 4)).unwrap();
            tx.put(T::HashedStorages, &slot(4, 3), &[55]).unwrap();
            check(&tx);
            tx.commit().unwrap();
            check(&env.read().unwrap());
            env.end_batch().unwrap();
        }
    }
}
