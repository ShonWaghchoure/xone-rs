//! Per-segment prune modes and the `PruneCheckpoints` rows.
//!
//! A row is keyed by the segment id and holds the configured mode and the first block the segment
//! still has (blocks below it are deleted). Every delete writes its row in the same write
//! transaction, so an interrupted pass never names a block as pruned that still has its rows, or
//! the reverse.
//!
//! Rollback: `PruneCheckpoints` was added without a `schema` gate. A build that does not know the
//! table does not open it and ignores its rows; the segment files and the manifest floors stay the
//! authority for what a segment holds, so a rollback neither loses nor misreads blocks. Started
//! again with this build, the rows are rewritten from the configured modes and the manifest.

use std::{fmt, str::FromStr};

use xone_db::mdbx::{MdbxError, Rd, Wr, T};

/// Blocks below the head that a mode never deletes: the fewest a `distance` may name, and the
/// margin `before` and `minimal` stay under.
pub const PRUNE_MARGIN: u64 = 64;

/// How much of one segment is kept. `Full` keeps the whole segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PruneMode {
    #[default]
    Full,
    /// The latest `N` blocks.
    Distance(u64),
    /// Blocks from `B` on; blocks below `B` are deleted.
    Before(u64),
    /// Only what the consensus and safety floors need.
    Minimal,
}

impl PruneMode {
    /// A `--history.*` window: 0 keeps the whole chain.
    pub fn from_window(n: u64) -> Self {
        if n == 0 {
            Self::Full
        } else {
            Self::Distance(n)
        }
    }

    /// The first block this mode keeps at `head`, before the consensus floor lowers it.
    /// `Minimal` asks for everything the floors allow.
    pub fn keep_from(self, head: u64) -> u64 {
        let margin = head.saturating_add(1).saturating_sub(PRUNE_MARGIN);
        match self {
            Self::Full => 0,
            Self::Distance(n) => head.saturating_add(1).saturating_sub(n),
            Self::Before(b) => b.min(margin),
            Self::Minimal => margin,
        }
    }

    fn encode(self) -> (u8, u64) {
        match self {
            Self::Full => (0, 0),
            Self::Distance(n) => (1, n),
            Self::Before(b) => (2, b),
            Self::Minimal => (3, 0),
        }
    }

    fn decode(tag: u8, arg: u64) -> Option<Self> {
        match tag {
            0 => Some(Self::Full),
            1 => Some(Self::Distance(arg)),
            2 => Some(Self::Before(arg)),
            3 => Some(Self::Minimal),
            _ => None,
        }
    }
}

impl FromStr for PruneMode {
    type Err = String;

    /// `full`, `minimal`, `distance:N` (N at least [`PRUNE_MARGIN`]) or `before:B`.
    fn from_str(s: &str) -> Result<Self, String> {
        let num = |n: &str| {
            n.parse::<u64>()
                .map_err(|_| format!("not a block number: {n}"))
        };
        match s.split_once(':') {
            None if s == "full" => Ok(Self::Full),
            None if s == "minimal" => Ok(Self::Minimal),
            Some(("distance", n)) => match num(n)? {
                n if n >= PRUNE_MARGIN => Ok(Self::Distance(n)),
                _ => Err(format!("distance must be at least {PRUNE_MARGIN}")),
            },
            Some(("before", n)) => Ok(Self::Before(num(n)?)),
            _ => Err("expected full, minimal, distance:N or before:B".into()),
        }
    }
}

impl fmt::Display for PruneMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("full"),
            Self::Distance(n) => write!(f, "distance:{n}"),
            Self::Before(b) => write!(f, "before:{b}"),
            Self::Minimal => f.write_str("minimal"),
        }
    }
}

/// A prunable segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneSegment {
    /// Senders are not stored, so there is never a row.
    SenderRecovery,
    TransactionLookup,
    Receipts,
    AccountHistory,
    StorageHistory,
    Bodies,
    /// The receipts `--history.retain-logs` keeps below the receipt floor.
    ReceiptsLogFilter,
}

impl PruneSegment {
    pub const ALL: [Self; 7] = [
        Self::SenderRecovery,
        Self::TransactionLookup,
        Self::Receipts,
        Self::AccountHistory,
        Self::StorageHistory,
        Self::Bodies,
        Self::ReceiptsLogFilter,
    ];

    /// The stored key.
    fn key(self) -> [u8; 1] {
        [match self {
            Self::SenderRecovery => 0,
            Self::TransactionLookup => 1,
            Self::Receipts => 2,
            Self::AccountHistory => 3,
            Self::StorageHistory => 4,
            Self::Bodies => 5,
            Self::ReceiptsLogFilter => 6,
        }]
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::SenderRecovery => "SenderRecovery",
            Self::TransactionLookup => "TransactionLookup",
            Self::Receipts => "Receipts",
            Self::AccountHistory => "AccountHistory",
            Self::StorageHistory => "StorageHistory",
            Self::Bodies => "Bodies",
            Self::ReceiptsLogFilter => "ReceiptsLogFilter",
        }
    }
}

/// One `PruneCheckpoints` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneCheckpoint {
    pub mode: PruneMode,
    /// Blocks below this are deleted; 0: nothing is.
    pub pruned_below: u64,
}

impl PruneCheckpoint {
    /// What a segment with no row has: nothing configured, nothing deleted.
    const UNSET: Self = Self {
        mode: PruneMode::Full,
        pruned_below: 0,
    };
}

const VERSION: u8 = 1;

fn enc(c: PruneCheckpoint) -> [u8; 18] {
    let (tag, arg) = c.mode.encode();
    let mut v = [0u8; 18];
    v[0] = VERSION;
    v[1] = tag;
    v[2..10].copy_from_slice(&arg.to_be_bytes());
    v[10..].copy_from_slice(&c.pruned_below.to_be_bytes());
    v
}

fn dec(v: &[u8]) -> Option<PruneCheckpoint> {
    let v: &[u8; 18] = v.try_into().ok()?;
    if v[0] != VERSION {
        return None;
    }
    Some(PruneCheckpoint {
        mode: PruneMode::decode(v[1], u64::from_be_bytes(v[2..10].try_into().ok()?))?,
        pruned_below: u64::from_be_bytes(v[10..].try_into().ok()?),
    })
}

/// The row of `s`; `None` when there is none. A row that does not decode is damage.
pub fn read(rd: &Rd<'_>, s: PruneSegment) -> Result<Option<PruneCheckpoint>, MdbxError> {
    rd.get(T::PruneCheckpoints, &s.key())?
        .map(|v| dec(&v).ok_or_else(MdbxError::corrupted))
        .transpose()
}

fn row(tx: &Wr<'_>, s: PruneSegment) -> Result<Option<PruneCheckpoint>, MdbxError> {
    tx.get(T::PruneCheckpoints, &s.key())?
        .map(|v| dec(&v).ok_or_else(MdbxError::corrupted))
        .transpose()
}

fn put(tx: &Wr<'_>, s: PruneSegment, c: PruneCheckpoint) -> Result<(), MdbxError> {
    tx.put(T::PruneCheckpoints, &s.key(), &enc(c))
}

/// Deletes every row, as in a datadir an older build pruned (tests).
#[doc(hidden)]
pub fn clear(tx: &Wr<'_>) -> Result<(), MdbxError> {
    PruneSegment::ALL
        .iter()
        .try_for_each(|s| tx.del(T::PruneCheckpoints, &s.key()))
}

/// Records that `s` now starts at `below`. With `lower` it may move down (a history backfill
/// brought blocks back); without, it only rises.
pub(super) fn moved(
    tx: &Wr<'_>,
    s: PruneSegment,
    below: u64,
    lower: bool,
) -> Result<(), MdbxError> {
    let old = row(tx, s)?;
    let c = old.unwrap_or(PruneCheckpoint::UNSET);
    let pruned_below = if lower {
        below
    } else {
        c.pruned_below.max(below)
    };
    if old.is_some_and(|o| o.pruned_below == pruned_below) {
        return Ok(());
    }
    put(tx, s, PruneCheckpoint { pruned_below, ..c })
}

/// Records the configured mode of `s`. Returns the first block still held when the new mode asks
/// for blocks below it, which are already deleted and do not come back.
pub(super) fn set_mode(
    tx: &Wr<'_>,
    s: PruneSegment,
    mode: PruneMode,
    head: u64,
) -> Result<Option<u64>, MdbxError> {
    let old = row(tx, s)?;
    let c = old.unwrap_or(PruneCheckpoint::UNSET);
    let widened = old.is_some() && c.mode != mode && mode.keep_from(head) < c.pruned_below;
    put(tx, s, PruneCheckpoint { mode, ..c })?;
    Ok(widened.then_some(c.pruned_below))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_parse_print_and_floor() {
        for s in ["full", "minimal", "distance:64", "before:9"] {
            assert_eq!(s.parse::<PruneMode>().unwrap().to_string(), s);
        }
        for s in ["distance:63", "distance:", "before:x", "none", "full:1"] {
            assert!(s.parse::<PruneMode>().is_err(), "{s}");
        }
        assert_eq!(PruneMode::Full.keep_from(1000), 0);
        assert_eq!(PruneMode::Distance(100).keep_from(1000), 901);
        assert_eq!(PruneMode::Before(500).keep_from(1000), 500);
        // never inside the margin, whatever block is named
        assert_eq!(PruneMode::Before(u64::MAX).keep_from(1000), 937);
        assert_eq!(PruneMode::Minimal.keep_from(1000), 937);
        assert_eq!(PruneMode::Minimal.keep_from(10), 0);
    }

    #[test]
    fn a_row_round_trips_and_damage_is_refused() {
        for mode in [
            PruneMode::Full,
            PruneMode::Distance(7),
            PruneMode::Before(8),
            PruneMode::Minimal,
        ] {
            let c = PruneCheckpoint {
                mode,
                pruned_below: 42,
            };
            assert_eq!(dec(&enc(c)), Some(c));
        }
        let mut v = enc(PruneCheckpoint::default());
        v[0] = 2;
        assert_eq!(dec(&v), None);
        assert_eq!(dec(&v[..17]), None);
    }
}
