//! `xone db tui`: a keyboard-driven browser of the `chain.mdbx` tables. Read-only and without the
//! datadir lock, so it runs beside a node; each screen is its own read transaction. The terminal
//! stays in line mode, so there is nothing to restore after `q`, end of input or Ctrl-C.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use alloy_primitives::{hex, B256};
use alloy_rlp::Decodable;
use clap::ArgMatches;
use xone_db::mdbx::{prefix_end, Env, T};

use super::db::{human, open_ro};
use super::fail;

const HELP: &str = "t tables   o <name|number> open   Enter/n next page   p previous page\n/<hex> keys with this prefix   v <row> whole value   q quit\n";

pub struct Browser {
    env: Env,
    page: usize,
    table: Option<T>,
    prefix: Vec<u8>,
    /// The first key of each page shown so far; the last one is the page on screen.
    starts: Vec<Vec<u8>>,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
    more: bool,
}

/// At most `max` bytes as hex, with the length of a longer one.
fn short(b: &[u8], max: usize) -> String {
    match b.get(..max) {
        Some(head) if b.len() > max => format!("{}..({} B)", hex::encode(head), b.len()),
        _ => hex::encode(b),
    }
}

/// What a value of a known table says.
fn decoded(t: T, v: &[u8]) -> Option<String> {
    let be = || v.try_into().ok().map(u64::from_be_bytes);
    match t {
        T::CanonicalHeaders if v.len() == 32 => Some(format!("block hash {}", B256::from_slice(v))),
        T::HeaderNumbers | T::Stages => be().map(|n| format!("block {n}")),
        T::HashedAccounts => xone_state::Account::decode(&mut &v[..]).ok().map(|a| {
            format!(
                "nonce {} balance {} storageRoot {} codeHash {}",
                a.nonce,
                a.balance
                    .to_u256()
                    .map_or_else(|| hex::encode(a.balance.to_be_bytes()), |v| v.to_string()),
                a.storage_root,
                a.code_hash
            )
        }),
        T::TxLookup if v.len() == 12 => {
            let (n, i) = v.split_at(8);
            Some(format!(
                "block {} index {}",
                u64::from_be_bytes(n.try_into().ok()?),
                u32::from_be_bytes(i.try_into().ok()?)
            ))
        }
        _ => None,
    }
}

impl Browser {
    pub fn new(env: Env, page: usize) -> Self {
        Self {
            env,
            page: page.max(1),
            table: None,
            prefix: Vec::new(),
            starts: Vec::new(),
            rows: Vec::new(),
            more: false,
        }
    }

    pub fn tables(&self) -> Result<String, String> {
        let rd = self.env.read().map_err(|e| e.to_string())?;
        let mut o = format!(
            "{:>3} {:<20} {:>14} {:>10} {:>5}\n",
            "#", "table", "entries", "size", "depth"
        );
        for (i, t) in T::ALL.into_iter().enumerate() {
            // an older database has not every optional table
            let Ok(s) = rd.stat_in(t.name()) else {
                continue;
            };
            o.push_str(&format!(
                "{i:>3} {:<20} {:>14} {:>10} {:>5}\n",
                t.name(),
                s.entries,
                human(s.bytes()),
                s.depth
            ));
        }
        Ok(o)
    }

    /// Reads the page from `from` and renders it.
    fn show(&mut self, from: Vec<u8>) -> Result<String, String> {
        let t = self.table.ok_or("no table is open: o <name>")?;
        let rd = self.env.read().map_err(|e| e.to_string())?;
        let mut rows = rd
            .range_limit(t, &from, prefix_end(&self.prefix).as_deref(), self.page + 1)
            .map_err(|e| e.to_string())?;
        self.more = rows.len() > self.page;
        rows.truncate(self.page);
        self.rows = rows;
        let mut o = format!(
            "{} page {}{}\n",
            t.name(),
            self.starts.len(),
            if self.more { "" } else { " (last)" }
        );
        for (i, (k, v)) in self.rows.iter().enumerate() {
            let value = decoded(t, v).unwrap_or_else(|| short(v, 32));
            o.push_str(&format!("{i:>3} {}  {value}\n", short(k, 40)));
        }
        Ok(o)
    }

    fn jump(&mut self, prefix: Vec<u8>) -> Result<String, String> {
        self.prefix = prefix;
        self.starts = vec![self.prefix.clone()];
        self.show(self.prefix.clone())
    }

    /// One input line to the text it shows; `None` quits.
    pub fn command(&mut self, line: &str) -> Option<String> {
        let line = line.trim();
        let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
        let out = match (cmd, arg.trim()) {
            ("q" | "quit", _) => return None,
            ("t", _) => self.tables(),
            ("o", name) => {
                let t = name
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| T::ALL.get(i).copied())
                    .or_else(|| T::from_name(name));
                match t {
                    Some(t) => {
                        self.table = Some(t);
                        self.jump(Vec::new())
                    }
                    None => Err(format!("no table {name:?}: t lists them")),
                }
            }
            ("" | "n", _) => match self.rows.last() {
                Some((k, _)) if self.more => {
                    let from = [k.as_slice(), &[0]].concat();
                    self.starts.push(from.clone());
                    self.show(from)
                }
                _ => Err("no next page".into()),
            },
            ("p", _) => {
                if self.starts.len() > 1 {
                    self.starts.pop();
                }
                self.show(self.starts.last().cloned().unwrap_or_default())
            }
            ("v", i) => i
                .parse::<usize>()
                .ok()
                .and_then(|i| self.rows.get(i))
                .zip(self.table)
                .map(|((k, v), t)| {
                    let mut o = format!("key   {}\nvalue {}\n", hex::encode(k), hex::encode(v));
                    if let Some(d) = decoded(t, v) {
                        o.push_str(&format!("      {d}\n"));
                    }
                    o
                })
                .ok_or_else(|| "v <row number on screen>".to_owned()),
            (c, _) if c.starts_with('/') => match hex::decode(&c[1..]) {
                Ok(p) => self.jump(p),
                Err(e) => Err(format!("prefix: {e}")),
            },
            _ => Ok(HELP.to_owned()),
        };
        Some(out.unwrap_or_else(|e| format!("{e}\n")))
    }
}

pub fn run(s: &ArgMatches) -> ExitCode {
    match browse(s) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(format!("db tui: {e}")),
    }
}

fn browse(s: &ArgMatches) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(
            "needs a terminal on stdin and stdout; in scripts use db inspect and db get".into(),
        );
    }
    let store = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from)
        .join("xone");
    let page = s
        .get_one::<String>("page")
        .map_or(Ok(20), |v| v.parse::<usize>())
        .map_err(|_| "--page: not a number")?;
    let mut b = Browser::new(open_ro(&store)?, page);
    let mut out = std::io::stdout();
    let mut lines = std::io::stdin().lock().lines();
    let mut screen = b.tables()? + HELP;
    loop {
        write!(out, "{screen}> ")
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
        let Some(line) = lines.next() else {
            return Ok(());
        };
        match b.command(&line.map_err(|e| e.to_string())?) {
            Some(s) => screen = s,
            None => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_pages_prefix_search_and_values() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let path = dir.path().join("chain.mdbx");
        {
            let env = Env::open(&path, &names).unwrap();
            let w = env.write().unwrap();
            for n in 0u64..5 {
                w.put(T::CanonicalHeaders, &n.to_be_bytes(), &[n as u8; 32])
                    .unwrap();
            }
            w.commit().unwrap();
        }
        let mut b = Browser::new(Env::open_read_only(&path).unwrap(), 2);
        let mut run = |line: &str| b.command(line).unwrap();
        let list = run("t");
        assert!(
            list.contains("CanonicalHeaders") && list.contains("     5"),
            "{list}"
        );
        let p1 = run("o CanonicalHeaders");
        assert!(
            p1.contains("page 1") && p1.contains("0000000000000001"),
            "{p1}"
        );
        assert!(!p1.contains("0000000000000002  "), "{p1}");
        assert!(run("").contains("0000000000000002"));
        let last = run("n");
        assert!(last.contains("page 3 (last)"), "{last}");
        assert!(run("n").contains("no next page"));
        assert!(run("p").contains("page 2"));
        let found = run("/0000000000000003");
        assert!(found.contains("0000000000000003  block hash"), "{found}");
        assert!(!found.contains("0000000000000004"), "{found}");
        assert!(run("v 0").contains(&"03".repeat(32)));
        assert!(run("o nothing").contains("no table"));
        assert!(run("/zz").contains("prefix"));
        assert!(run("?").contains("q quit"));
        assert!(b.command("q").is_none());
    }
}
