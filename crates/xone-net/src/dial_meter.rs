//! Outbound dial counters: attempts, outcomes by reason, and dials skipped before a
//! connection is tried. Labels are a fixed set; node identities are never labels.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::rlpx::DisconnectReason;
use crate::NetError;

/// Dial results, in [`DialSnapshot::outcomes`] order.
pub const OUTCOMES: [&str; 7] = [
    "ok",
    "too_many_peers",
    "timeout",
    "refused",
    "closed",
    "unreachable",
    "other",
];

/// Why a candidate was not dialled, in [`DialSnapshot::skips`] order.
pub const SKIPS: [&str; 4] = ["connected", "backoff", "group_full", "cooldown"];

pub const OK: usize = 0;
pub const TOO_MANY_PEERS: usize = 1;
pub const TIMEOUT: usize = 2;
pub const REFUSED: usize = 3;
pub const CLOSED: usize = 4;
pub const UNREACHABLE: usize = 5;
pub const OTHER: usize = 6;

pub const SKIP_CONNECTED: usize = 0;
pub const SKIP_BACKOFF: usize = 1;
pub const SKIP_GROUP_FULL: usize = 2;
pub const SKIP_COOLDOWN: usize = 3;

/// Shared counters of one node's outbound dials.
#[derive(Default)]
pub struct DialMeter {
    attempts: AtomicU64,
    outcomes: [AtomicU64; OUTCOMES.len()],
    skips: [AtomicU64; SKIPS.len()],
    table: AtomicU64,
}

/// A copy of the counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DialSnapshot {
    pub attempts: u64,
    pub outcomes: [u64; OUTCOMES.len()],
    pub skips: [u64; SKIPS.len()],
    /// discv4 table size at the last discovery tick.
    pub table: u64,
}

impl DialMeter {
    /// One outbound dial that was started.
    pub fn attempt(&self) {
        self.attempts.fetch_add(1, Relaxed);
    }

    /// Records the result of a started dial.
    pub fn outcome(&self, i: usize) {
        if let Some(a) = self.outcomes.get(i) {
            a.fetch_add(1, Relaxed);
        }
    }

    /// Records a failed dial from its error.
    pub fn fail(&self, e: &NetError) {
        self.outcome(classify(e));
    }

    /// One candidate that was not dialled; `i` indexes [`SKIPS`].
    pub fn skip(&self, i: usize) {
        self.skip_n(i, 1);
    }

    /// `n` candidates that were not dialled for the same reason.
    pub fn skip_n(&self, i: usize, n: u64) {
        if n == 0 {
            return;
        }
        if let Some(a) = self.skips.get(i) {
            a.fetch_add(n, Relaxed);
        }
    }

    /// Discovery table size at this tick.
    pub fn set_table(&self, n: usize) {
        self.table
            .store(u64::try_from(n).unwrap_or(u64::MAX), Relaxed);
    }

    pub fn snapshot(&self) -> DialSnapshot {
        DialSnapshot {
            attempts: self.attempts.load(Relaxed),
            outcomes: std::array::from_fn(|i| self.outcomes[i].load(Relaxed)),
            skips: std::array::from_fn(|i| self.skips[i].load(Relaxed)),
            table: self.table.load(Relaxed),
        }
    }
}

impl DialSnapshot {
    /// One line for the snap-sync and discovery logs.
    pub fn summary(&self) -> String {
        format!(
            "table {} attempts {} ok {} too_many_peers {} timeout {} refused {} closed {} unreachable {} other {} skipped connected {} backoff {} group_full {} cooldown {}",
            self.table,
            self.attempts,
            self.outcomes[OK],
            self.outcomes[TOO_MANY_PEERS],
            self.outcomes[TIMEOUT],
            self.outcomes[REFUSED],
            self.outcomes[CLOSED],
            self.outcomes[UNREACHABLE],
            self.outcomes[OTHER],
            self.skips[SKIP_CONNECTED],
            self.skips[SKIP_BACKOFF],
            self.skips[SKIP_GROUP_FULL],
            self.skips[SKIP_COOLDOWN],
        )
    }
}

/// Maps a dial error onto [`OUTCOMES`].
pub fn classify(e: &NetError) -> usize {
    match e {
        // refused by this node, or by the remote peer
        NetError::Rejected(DisconnectReason::TooManyPeers)
        | NetError::Disconnect(DisconnectReason::TooManyPeers) => TOO_MANY_PEERS,
        NetError::Timeout(_) => TIMEOUT,
        NetError::Closed | NetError::Disconnect(_) | NetError::Ecies(_) => CLOSED,
        NetError::Io(io) => match io.kind() {
            ErrorKind::ConnectionRefused => REFUSED,
            ErrorKind::TimedOut => TIMEOUT,
            ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::NetworkDown => UNREACHABLE,
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe => CLOSED,
            _ => OTHER,
        },
        _ => OTHER,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn classifies_the_failures_a_cold_sync_records() {
        assert_eq!(
            classify(&NetError::Rejected(DisconnectReason::TooManyPeers)),
            TOO_MANY_PEERS
        );
        // what a full remote peer sends
        assert_eq!(
            classify(&NetError::Disconnect(DisconnectReason::TooManyPeers)),
            TOO_MANY_PEERS
        );
        assert_eq!(
            classify(&NetError::Disconnect(DisconnectReason::UselessPeer)),
            CLOSED
        );
        assert_eq!(classify(&NetError::Timeout("dial")), TIMEOUT);
        assert_eq!(classify(&NetError::Timeout("handshake")), TIMEOUT);
        assert_eq!(
            classify(&NetError::Io(Error::from(ErrorKind::ConnectionRefused))),
            REFUSED
        );
        assert_eq!(classify(&NetError::Closed), CLOSED);
        assert_eq!(
            classify(&NetError::Io(Error::from(ErrorKind::NetworkUnreachable))),
            UNREACHABLE
        );
        assert_eq!(classify(&NetError::Banned), OTHER);
    }

    #[test]
    fn counts_attempts_outcomes_skips_and_table_size() {
        let m = DialMeter::default();
        m.attempt();
        m.attempt();
        m.outcome(OK);
        m.fail(&NetError::Timeout("dial"));
        m.skip(SKIP_GROUP_FULL);
        m.skip(SKIP_GROUP_FULL);
        m.set_table(42);
        let s = m.snapshot();
        assert_eq!(s.attempts, 2);
        assert_eq!(s.outcomes[OK], 1);
        assert_eq!(s.outcomes[TIMEOUT], 1);
        assert_eq!(s.skips[SKIP_GROUP_FULL], 2);
        assert_eq!(s.table, 42);
        m.outcome(99);
        m.skip(99);
        assert_eq!(m.snapshot().outcomes[OTHER], 0);
    }
}
