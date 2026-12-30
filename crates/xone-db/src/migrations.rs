//! Reversible, versioned migrations of `chain.mdbx`.
//!
//! Two `Meta` rows. `schema_version` (u32 LE) says which steps of [`REGISTRY`] the database has
//! applied. `migration_in_progress` (`from u32 LE || to u32 LE`) is committed before a step and
//! cleared by the commit that applies it, so a stop between the two is visible at the next open.
//! Version 1 is stored as no row: a datadir made before this module is version 1, and a round trip
//! back to 1 leaves `Meta` as it was.
//!
//! This is not the `schema` row ([`crate::mdbx::KNOWN_SCHEMA`]): that is the table layout, upgraded
//! by the node at open and never downgraded. A step registered here is run by the operator
//! (`xone db migrate`) and can be undone. The signer safety store is not part of `chain.mdbx` and no
//! step may touch it.
use std::path::Path;

use crate::mdbx::{refuse_newer_layout, Env, MdbxError, Rd, Wr, T};

pub const VERSION_KEY: &[u8] = b"schema_version";
pub const IN_PROGRESS_KEY: &[u8] = b"migration_in_progress";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SchemaVersion(pub u32);

impl std::fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// The version a datadir without a `schema_version` row holds, and the oldest this build reads.
pub const MIN_SUPPORTED: SchemaVersion = SchemaVersion(1);
/// The version this build reads and writes.
pub const CURRENT: SchemaVersion = SchemaVersion(1);

/// The `Meta` `schema` layout one release before [`crate::mdbx::KNOWN_SCHEMA`]: the layout
/// `xone-sync` gives a new or snap-synced datadir opened with the `N-1` opt-in
/// (`--db.compat-schema previous`), so the previous release can open it during a rollout.
/// Raise it together with `KNOWN_SCHEMA`, or register the layout step in [`REGISTRY`];
/// [`layout_bump_is_covered`] is checked by a test.
pub const PREVIOUS_LAYOUT: u64 = 11;

/// Whether a layout bump is covered: the previous layout is `known - 1` (the `N-1` opt-in writes
/// it), or a migration step is registered.
pub const fn layout_bump_is_covered(known: u64, previous: u64, registered: usize) -> bool {
    previous + 1 == known || registered > 0
}

/// One schema step between two adjacent versions. `up` and `down` run inside one write
/// transaction with the version row, so a step is applied whole or not at all.
// ponytail: one transaction per step; a step too large for that needs cursor batches here.
pub trait Migration: Sync {
    fn from(&self) -> SchemaVersion;
    fn to(&self) -> SchemaVersion;
    fn up(&self, tx: &Wr<'_>) -> Result<(), MdbxError>;
    fn down(&self, tx: &Wr<'_>) -> Result<(), MdbxError>;
    /// False when `down` cannot restore the old rows; a downgrade across the step is refused.
    fn reversible(&self) -> bool {
        true
    }
}

/// The steps of this build, in ascending order. A new one raises [`CURRENT`].
pub const REGISTRY: &[&dyn Migration] = &[];

const _: () = assert!(CURRENT.0 == MIN_SUPPORTED.0 + REGISTRY.len() as u32);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Mdbx(#[from] MdbxError),
    #[error("{0}")]
    Layout(String),
    #[error("the Meta row {0} is malformed; restore chain.mdbx from a backup")]
    Malformed(&'static str),
    #[error("no migration path from schema version {0} to {1} in this build; run `xone db migrate` with the build that wrote version {0}")]
    NoPath(SchemaVersion, SchemaVersion),
    #[error("the step {0} -> {1} cannot be reversed; nothing was changed. To go back to version {0}, restore a backup taken before the upgrade")]
    Irreversible(SchemaVersion, SchemaVersion),
    #[error("a migration {0} -> {1} was interrupted but the database is at version {2}; restore chain.mdbx from a backup")]
    Torn(SchemaVersion, SchemaVersion, SchemaVersion),
}

/// What the two `Meta` rows say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub version: SchemaVersion,
    /// The step that was started and not committed.
    pub in_progress: Option<(SchemaVersion, SchemaVersion)>,
}

pub fn status(rd: &Rd<'_>) -> Result<Status, Error> {
    decode(
        rd.get(T::Meta, VERSION_KEY)?,
        rd.get(T::Meta, IN_PROGRESS_KEY)?,
    )
}

fn decode(version: Option<Vec<u8>>, marker: Option<Vec<u8>>) -> Result<Status, Error> {
    let version = match version {
        None => MIN_SUPPORTED,
        Some(v) => match <[u8; 4]>::try_from(v.as_slice()).map(u32::from_le_bytes) {
            Ok(n) if n >= MIN_SUPPORTED.0 => SchemaVersion(n),
            _ => return Err(Error::Malformed("schema_version")),
        },
    };
    let in_progress = match marker {
        None => None,
        Some(v) => {
            let a = <[u8; 8]>::try_from(v.as_slice())
                .map_err(|_| Error::Malformed("migration_in_progress"))?;
            let word =
                |i: usize| SchemaVersion(u32::from_le_bytes([a[i], a[i + 1], a[i + 2], a[i + 3]]));
            Some((word(0), word(4)))
        }
    };
    Ok(Status {
        version,
        in_progress,
    })
}

/// Why a build that reads `current` must not open a database in this state, with the command that
/// fixes it. `strict` is the guard of openers that write; the read-only tools pass false, so an
/// interrupted or older database can still be inspected.
pub fn refusal(s: Status, current: SchemaVersion, strict: bool) -> Option<String> {
    let v = s.version;
    if v > current {
        return Some(format!(
            "chain.mdbx has schema version {v}, newer than version {current} of this build: with the \
             build that wrote it, run `xone db migrate --target {current}`, then start this build"
        ));
    }
    if !strict {
        return None;
    }
    if let Some((from, to)) = s.in_progress {
        return Some(format!(
            "chain.mdbx has an interrupted migration {from} -> {to}: run `xone db migrate --target \
             {v}` to clear it, or `--target {to}` to run it again"
        ));
    }
    (v < current).then(|| {
        format!(
            "chain.mdbx has schema version {v}, older than version {current} of this build: run \
             `xone db migrate --target {current}`"
        )
    })
}

/// Stores `v` in `tx`. Version 1 is the absent row.
pub fn set_version(tx: &Wr<'_>, v: SchemaVersion) -> Result<(), MdbxError> {
    if v == MIN_SUPPORTED {
        tx.del(T::Meta, VERSION_KEY)?;
        return Ok(());
    }
    tx.put(T::Meta, VERSION_KEY, &v.0.to_le_bytes())
}

/// The steps from `from` to `to` in run order, each with `true` for `up`. Fails before anything
/// runs when the registry has no path or a downgrade crosses an irreversible step.
fn plan<'a>(
    registry: &[&'a dyn Migration],
    from: SchemaVersion,
    to: SchemaVersion,
) -> Result<Vec<(&'a dyn Migration, bool)>, Error> {
    let up = to > from;
    let (mut at, mut steps) = (from, Vec::new());
    while at != to {
        let step = registry
            .iter()
            .find(|m| if up { m.from() == at } else { m.to() == at })
            .ok_or(Error::NoPath(from, to))?;
        if !up && !step.reversible() {
            return Err(Error::Irreversible(step.from(), step.to()));
        }
        at = if up { step.to() } else { step.from() };
        steps.push((*step, up));
    }
    Ok(steps)
}

/// Moves the database at `db` (an existing `chain.mdbx`) to `target`, one committed step at a
/// time, and returns the version it started from. The caller holds the datadir lock. A marker left
/// by an interrupted step is cleared: the step never committed, so the rows are at its start.
pub fn migrate(
    db: &Path,
    registry: &[&dyn Migration],
    target: SchemaVersion,
) -> Result<SchemaVersion, Error> {
    refuse_newer_layout(db).map_err(Error::Layout)?;
    let now = {
        let env = Env::open_read_only(db)?;
        let rd = env.read()?;
        status(&rd)?
    };
    if let Some((from, to)) = now.in_progress {
        if now.version != from {
            return Err(Error::Torn(from, to, now.version));
        }
    }
    let steps = plan(registry, now.version, target)?;
    if steps.is_empty() && now.in_progress.is_none() {
        return Ok(now.version);
    }
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(db, &names)?;
    if steps.is_empty() {
        let tx = env.write()?;
        tx.del(T::Meta, IN_PROGRESS_KEY)?;
        tx.commit()?;
    }
    for (step, up) in steps {
        let (from, to) = if up {
            (step.from(), step.to())
        } else {
            (step.to(), step.from())
        };
        let mut marker = from.0.to_le_bytes().to_vec();
        marker.extend_from_slice(&to.0.to_le_bytes());
        let tx = env.write()?;
        tx.put(T::Meta, IN_PROGRESS_KEY, &marker)?;
        tx.commit()?;
        let tx = env.write()?;
        if up {
            step.up(&tx)?;
        } else {
            step.down(&tx)?;
        }
        set_version(&tx, to)?;
        tx.del(T::Meta, IN_PROGRESS_KEY)?;
        tx.commit()?;
    }
    Ok(now.version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const V1: SchemaVersion = SchemaVersion(1);
    const V2: SchemaVersion = SchemaVersion(2);
    const V3: SchemaVersion = SchemaVersion(3);
    const CRASH_ENV: &str = "XONE_TEST_MIGRATION_CRASH_DB";

    /// Synthetic step: every `Bytecodes` value gets a trailing byte.
    struct Tag;
    impl Migration for Tag {
        fn from(&self) -> SchemaVersion {
            V1
        }
        fn to(&self) -> SchemaVersion {
            V2
        }
        fn up(&self, tx: &Wr<'_>) -> Result<(), MdbxError> {
            for (k, mut v) in tx.range(T::Bytecodes, &[], None)? {
                v.push(0xee);
                tx.put(T::Bytecodes, &k, &v)?;
            }
            Ok(())
        }
        fn down(&self, tx: &Wr<'_>) -> Result<(), MdbxError> {
            for (k, mut v) in tx.range(T::Bytecodes, &[], None)? {
                v.pop();
                tx.put(T::Bytecodes, &k, &v)?;
            }
            Ok(())
        }
    }

    struct OneWay;
    impl Migration for OneWay {
        fn from(&self) -> SchemaVersion {
            V2
        }
        fn to(&self) -> SchemaVersion {
            V3
        }
        fn up(&self, _: &Wr<'_>) -> Result<(), MdbxError> {
            Ok(())
        }
        fn down(&self, _: &Wr<'_>) -> Result<(), MdbxError> {
            unreachable!("refused before any step")
        }
        fn reversible(&self) -> bool {
            false
        }
    }

    /// Writes, then ends the process before the commit.
    struct Crash;
    impl Migration for Crash {
        fn from(&self) -> SchemaVersion {
            V1
        }
        fn to(&self) -> SchemaVersion {
            V2
        }
        fn up(&self, tx: &Wr<'_>) -> Result<(), MdbxError> {
            Tag.up(tx)?;
            std::process::abort();
        }
        fn down(&self, _: &Wr<'_>) -> Result<(), MdbxError> {
            Ok(())
        }
    }

    fn database(dir: &Path) -> PathBuf {
        let db = dir.join("chain.mdbx");
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&db, &names).unwrap();
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"gen", &7u64.to_le_bytes()).unwrap();
        for i in 0..32u8 {
            tx.put(T::Bytecodes, &[i; 32], &[i; 8]).unwrap();
        }
        tx.commit().unwrap();
        db
    }

    type Rows = Vec<Vec<(Vec<u8>, Vec<u8>)>>;
    fn dump(db: &Path) -> Rows {
        let env = Env::open_read_only(db).unwrap();
        let rd = env.read().unwrap();
        T::ALL
            .iter()
            .map(|t| rd.range(*t, &[], None).unwrap())
            .collect()
    }

    fn state(db: &Path) -> Status {
        let env = Env::open_read_only(db).unwrap();
        let rd = env.read().unwrap();
        status(&rd).unwrap()
    }

    #[test]
    fn up_then_down_leaves_every_table_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let db = database(dir.path());
        let before = dump(&db);
        assert_eq!(migrate(&db, &[&Tag], V2).unwrap(), V1);
        assert_eq!(state(&db).version, V2);
        assert_ne!(dump(&db), before);
        assert_eq!(migrate(&db, &[&Tag], V1).unwrap(), V2);
        assert_eq!(dump(&db), before);
    }

    #[test]
    fn a_downgrade_across_an_irreversible_step_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db = database(dir.path());
        migrate(&db, &[&Tag, &OneWay], V3).unwrap();
        let before = dump(&db);
        let e = migrate(&db, &[&Tag, &OneWay], V1).unwrap_err();
        assert!(matches!(e, Error::Irreversible(V2, V3)), "{e}");
        assert!(e.to_string().contains("restore a backup"));
        assert_eq!(dump(&db), before);
    }

    #[test]
    fn a_target_without_a_path_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = database(dir.path());
        assert!(matches!(migrate(&db, &[], V2), Err(Error::NoPath(V1, V2))));
    }

    /// The child of [`a_stop_inside_a_step_is_detected_and_cleared`]; does nothing on its own.
    #[test]
    fn crash_child() {
        if let Some(db) = std::env::var_os(CRASH_ENV) {
            let _ = migrate(Path::new(&db), &[&Crash], V2);
        }
    }

    #[test]
    fn a_stop_inside_a_step_is_detected_and_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let db = database(dir.path());
        let before = dump(&db);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "migrations::tests::crash_child"])
            .env(CRASH_ENV, &db)
            .output()
            .unwrap();
        assert!(!child.status.success(), "the child did not abort");
        let s = state(&db);
        assert_eq!(
            s,
            Status {
                version: V1,
                in_progress: Some((V1, V2)),
            }
        );
        let why = refusal(s, CURRENT, true).unwrap();
        assert!(why.contains("interrupted migration 1 -> 2"), "{why}");
        assert!(crate::mdbx::refuse_newer_schema(&db).is_err());
        assert_eq!(crate::mdbx::refuse_newer_schema_read_only(&db), Ok(()));
        migrate(&db, &[], V1).unwrap();
        assert_eq!(dump(&db), before);
    }

    #[test]
    fn a_newer_version_is_refused_by_every_guard_with_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let db = database(dir.path());
        migrate(&db, &[&Tag], V2).unwrap();
        for guard in [
            crate::mdbx::refuse_newer_schema,
            crate::mdbx::refuse_newer_schema_read_only,
            crate::mdbx::refuse_newer_schema_if_readable,
        ] {
            let why = guard(&db).unwrap_err();
            assert!(why.contains("`xone db migrate --target 1`"), "{why}");
        }
        assert!(crate::mdbx::compact(&db, &dir.path().join("copy")).is_err());
    }

    #[test]
    fn an_older_version_is_refused_with_the_upgrade_command() {
        let s = Status {
            version: V1,
            in_progress: None,
        };
        assert!(refusal(s, V2, true)
            .unwrap()
            .contains("`xone db migrate --target 2`"));
        assert_eq!(refusal(s, V2, false), None);
        assert_eq!(refusal(s, V1, true), None);
    }
}
