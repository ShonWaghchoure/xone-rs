//! era1 and EraE history archives: export a block range and import a
//! directory of files through `Core::import_run`, 8192 blocks per file.
//! era1 is pre-merge (`xone export-era` / `import-era`, `admin_exportHistory` /
//! `admin_importHistory`), Ethereum networks only. EraE (`.ere`, `noproofs`) covers pre- and
//! post-merge history and XDC chains (`xone export-erae` / `import-erae`,
//! `admin_exportEraHistory` / `admin_importEraHistory`).

use std::{
    borrow::Cow,
    fs,
    path::{Path, PathBuf},
};

use alloy_primitives::B256;
use xone_chainspec::Network;
use xone_sync::{era, era1, erae};

use crate::services::core::{now, Core};

/// Ethereum mainnet's genesis: its full era1 files are checked against the built-in roots.
pub const MAINNET_GENESIS: B256 =
    alloy_primitives::b256!("d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3");

/// Blocks per `Core::import_run`, as `xone bench sync` and the follower's download batches.
const RUN: usize = 192;

/// Blocks per era1 / EraE file.
pub const ERA: u64 = 8192;

/// Refuses a network that has no era1 or consensus-layer era files.
pub fn ethereum_only(core: &Core) -> Result<(), String> {
    if core.spec.ethereum_rules {
        Ok(())
    } else {
        Err("history archives exist for Ethereum networks only (use --chain)".into())
    }
}

pub fn xdc_network_name(chain_id: u64) -> Cow<'static, str> {
    match chain_id {
        50 => "xdc".into(),
        5151 => "localnet".into(),
        _ => Network::ALL
            .into_iter()
            .find(|n| n.try_spec().is_ok_and(|s| s.chain_id == chain_id))
            .map_or_else(|| format!("xdc{chain_id}").into(), |n| n.name().into()),
    }
}

/// A trusted accumulator list: one root per line.
pub fn accumulators(path: &Path) -> Result<Vec<B256>, String> {
    let p = path.display();
    fs::read_to_string(path)
        .map_err(|e| format!("{p}: {e}"))?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim().parse().map_err(|e| format!("{p}: {l}: {e}")))
        .collect()
}

/// The `.era1` files of a directory, in era order.
pub fn local_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "era1"))
        .collect();
    v.sort();
    Ok(v)
}

/// What an import did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Imported {
    pub files: u64,
    pub blocks: u64,
}

/// Verifies every file (chain links, total difficulty, accumulator root against its name and the
/// trusted list) and imports its blocks above the head within `from..=to` (`to` 0: no end).
/// Files outside the range are skipped unread. `known` is the operator's list; without it, full
/// mainnet files are checked against the built-in roots.
pub fn import(
    core: &Core,
    files: &[PathBuf],
    known: Option<&[B256]>,
    from: u64,
    to: u64,
) -> Result<Imported, String> {
    ethereum_only(core)?;
    // the built-in mainnet roots are those of full epochs: a shorter file (a test fixture, a cut
    // range) has another root and is checked by its links, its name and its own root
    let builtin = (known.is_none() && core.spec.genesis_hash == MAINNET_GENESIS)
        .then(era1::mainnet_accumulators);
    let pq_v06_from = match core.spec.pq_v06_sidecar_block {
        xone_chainspec::ForkBlock::At(n) => Some(n),
        _ => None,
    };
    let last = if to == 0 { u64::MAX } else { to };
    let mut done = Imported::default();
    let result = (|| -> Result<(), String> {
        for path in files {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let raw = fs::read(path).map_err(|e| format!("{name}: {e}"))?;
            let e = era1::read_pq_v06(&raw, pq_v06_from).map_err(|e| format!("{name}: {e}"))?;
            let (Some(lo), Some(hi)) = (e.blocks.first(), e.blocks.last()) else {
                continue;
            };
            if hi.header.number < from || lo.header.number > last {
                continue;
            }
            era1::verify(&e).map_err(|e| format!("{name}: {e}"))?;
            let full = u64::try_from(e.blocks.len()).is_ok_and(|n| n == ERA);
            let list = known.or(builtin.as_deref().filter(|_| full));
            era1::check_known(&e, name, list).map_err(|e| format!("{name}: {e}"))?;
            done.files += 1;
            let mut run = Vec::new();
            for b in &e.blocks {
                let n = b.header.number;
                if n <= core.head().0 || n < from || n > last {
                    continue;
                }
                run.push(
                    era1::parts_of_pq_v06(b, pq_v06_from).map_err(|e| format!("block {n}: {e}"))?,
                );
            }
            // batches through the pipelined import, as the follower and `xone bench sync` do
            while !run.is_empty() {
                let rest = run.split_off(run.len().min(RUN));
                let (start, want) = (core.head().0 + 1, run.len());
                let got = core
                    .import_run(std::mem::replace(&mut run, rest), now())
                    .map_err(|e| format!("block {start}: {e}"))?;
                done.blocks += u64::try_from(got).unwrap_or(u64::MAX);
                if got != want {
                    let at = start.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
                    return Err(format!("block {at}: not adopted"));
                }
            }
        }
        Ok(())
    })();
    core.chain.flush_pipeline().map_err(|e| e.to_string())?;
    result.map(|()| done)
}

/// Writes `first..=last` to `dir` as era1 files, one per era (a range that cuts an era writes a
/// short file); the number of files. Pre-merge blocks only.
pub fn export(
    core: &Core,
    network: &str,
    dir: &Path,
    first: u64,
    last: u64,
) -> Result<u64, String> {
    ethereum_only(core)?;
    let head = core.head().0;
    if first > last || last > head {
        return Err(format!(
            "export range {first}..={last} is not within 0..={head}"
        ));
    }
    if let xone_chainspec::ForkBlock::At(merge) = core.spec.merge {
        if last >= merge {
            return Err(format!(
                "era1 holds pre-merge blocks only: the range must end below {merge}"
            ));
        }
    }
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (mut files, mut start) = (0u64, first);
    while start <= last {
        let end = (start - start % ERA + (ERA - 1)).min(last);
        let mut blocks = Vec::new();
        for n in start..=end {
            let hash = core
                .hist
                .read()
                .hash_at(n)
                .ok_or(format!("block {n} is not held"))?;
            let header = core
                .hist
                .read()
                .header_at(n)
                .map(std::borrow::Cow::into_owned)
                .ok_or(format!("header of block {n} is not held"))?;
            let (body, receipts) = core
                .records(n, hash)
                .ok_or(format!("body or receipts of block {n} are not held"))?;
            let td = core
                .td(n, hash)
                .ok_or(format!("total difficulty of block {n} is not known"))?;
            blocks.push(era1::block_of(&header, &body, &receipts, td).map_err(|e| e.to_string())?);
        }
        let pq_v06_from = match core.spec.pq_v06_sidecar_block {
            xone_chainspec::ForkBlock::At(n) => Some(n),
            _ => None,
        };
        let raw = era1::write(&blocks).map_err(|e| e.to_string())?;
        let acc = era1::read_pq_v06(&raw, pq_v06_from)
            .map_err(|e| e.to_string())?
            .accumulator;
        let path = dir.join(era1::file_name(network, start / ERA, acc));
        fs::write(&path, raw).map_err(|e| format!("{}: {e}", path.display()))?;
        files += 1;
        start = end + 1;
    }
    Ok(files)
}

/// The `.ere` / `.erae` files of a directory, in name order.
pub fn local_erae_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(erae::is_erae_name)
        })
        .collect();
    v.sort();
    Ok(v)
}

fn checksums_path(dir: &Path) -> PathBuf {
    dir.join("checksums_sha256.txt")
}

/// Verifies each EraE file (layout, parent links, total difficulty and accumulator when present,
/// sha256 against `known` or `dir/checksums_sha256.txt` when that file exists) and imports blocks
/// above the head within `from..=to` (`to` 0: no end). On an XDC chain every file is first checked
/// against the chain ([`check_chain`]), so a refused file leaves the datadir as it was.
pub fn import_erae(
    core: &Core,
    files: &[PathBuf],
    checksums: Option<&str>,
    from: u64,
    to: u64,
) -> Result<Imported, String> {
    let listed = checksums.map(str::to_string).or_else(|| {
        files
            .first()
            .and_then(|p| p.parent().map(checksums_path))
            .and_then(|p| fs::read_to_string(p).ok())
    });
    let last = if to == 0 { u64::MAX } else { to };
    let pq_v06_from = match core.spec.pq_v06_sidecar_block {
        xone_chainspec::ForkBlock::At(n) => Some(n),
        _ => None,
    };
    let open = |path: &Path| -> Result<Option<erae::Erae>, String> {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let raw = fs::read(path).map_err(|e| format!("{name}: {e}"))?;
        if let Some(sums) = listed.as_deref() {
            let want = erae::checksum_for(sums, name)
                .ok_or_else(|| format!("{name}: no checksum in the list"))?;
            let got = erae::sha256_hex(&raw);
            if got != want {
                return Err(format!("{name}: checksum {got} does not match {want}"));
            }
        }
        let e = erae::read_pq_v06(&raw, pq_v06_from).map_err(|e| format!("{name}: {e}"))?;
        let (Some(lo), Some(hi)) = (e.blocks.first(), e.blocks.last()) else {
            return Ok(None);
        };
        if hi.header.number < from || lo.header.number > last {
            return Ok(None);
        }
        erae::verify(&e).map_err(|e| format!("{name}: {e}"))?;
        Ok(Some(e))
    };
    if !core.spec.ethereum_rules {
        let mut tip = core.head();
        for path in files {
            if let Some(e) = open(path)? {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                check_chain(core, &e, &mut tip).map_err(|e| format!("{name}: {e}"))?;
            }
        }
    }
    let mut done = Imported::default();
    let result = (|| -> Result<(), String> {
        for path in files {
            let Some(e) = open(path)? else {
                continue;
            };
            done.files += 1;
            let mut run = Vec::new();
            for b in &e.blocks {
                let n = b.header.number;
                if n <= core.head().0 || n < from || n > last {
                    continue;
                }
                run.push(
                    erae::parts_of_pq_v06(b, pq_v06_from).map_err(|e| format!("block {n}: {e}"))?,
                );
            }
            while !run.is_empty() {
                let rest = run.split_off(run.len().min(RUN));
                let (start, want) = (core.head().0 + 1, run.len());
                let got = core
                    .import_run(std::mem::replace(&mut run, rest), now())
                    .map_err(|e| format!("block {start}: {e}"))?;
                done.blocks += u64::try_from(got).unwrap_or(u64::MAX);
                if got != want {
                    let at = start.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
                    return Err(format!("block {at}: not adopted"));
                }
            }
        }
        Ok(())
    })();
    core.chain.flush_pipeline().map_err(|e| e.to_string())?;
    result.map(|()| done)
}

fn check_chain(core: &Core, e: &erae::Erae, tip: &mut (u64, B256)) -> Result<(), String> {
    let head = core.head().0;
    for b in &e.blocks {
        let (n, hash) = (b.header.number, b.header.hash());
        if n == 0 && hash != core.genesis {
            return Err(format!(
                "genesis {hash} is not this chain's genesis {}: the file is of another network",
                core.genesis
            ));
        }
        core.chain
            .check_required(&b.header)
            .map_err(|e| format!("{e}: the file is of another network or branch"))?;
        let held = if n == tip.0 {
            Some(tip.1)
        } else if n <= head {
            core.hist.read().hash_at(n)
        } else {
            None
        };
        if held.is_some_and(|h| h != hash) {
            return Err(format!(
                "block {n} {hash} is not this chain's block: the file is of another network or branch"
            ));
        }
        if n > tip.0 {
            if n != tip.0.saturating_add(1) || b.header.parent_hash != tip.1 {
                return Err(format!(
                    "block {n} does not continue this chain from block {} {}: the file is of another network or branch, or an earlier file is missing",
                    tip.0, tip.1
                ));
            }
            *tip = (n, hash);
        }
    }
    Ok(())
}

/// The consensus `.era` files of a directory, in name order.
pub fn local_era_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(era::is_era_name)
        })
        .collect();
    v.sort();
    Ok(v)
}

/// Imports the execution payloads of consensus-layer `.era` files: each file's blocks
/// are decoded from the signed beacon blocks, rebuilt into execution headers checked against
/// the payload's block hash and parent links, and blocks above the head within `from..=to`
/// (`to` 0: no end) go through the node's block validation and durable commit. Signatures and
/// the beacon state are not checked; the execution chain is.
pub fn import_era_cl(
    core: &Core,
    files: &[PathBuf],
    from: u64,
    to: u64,
) -> Result<Imported, String> {
    ethereum_only(core)?;
    let last = if to == 0 { u64::MAX } else { to };
    let mut done = Imported::default();
    let result = (|| -> Result<(), String> {
        for path in files {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let raw = fs::read(path).map_err(|e| format!("{name}: {e}"))?;
            let blocks = era::read(&raw).map_err(|e| format!("{name}: {e}"))?;
            drop(raw);
            let (Some(lo), Some(hi)) = (blocks.first(), blocks.last()) else {
                continue;
            };
            if hi.header.number < from || lo.header.number > last {
                continue;
            }
            done.files += 1;
            let mut run: Vec<_> = blocks
                .into_iter()
                .filter(|b| {
                    let n = b.header.number;
                    n > core.head().0 && n >= from && n <= last
                })
                .map(|b| (b.header, b.body))
                .collect();
            while !run.is_empty() {
                let rest = run.split_off(run.len().min(RUN));
                let (start, want) = (core.head().0 + 1, run.len());
                let got = core
                    .import_run(std::mem::replace(&mut run, rest), now())
                    .map_err(|e| format!("block {start}: {e}"))?;
                done.blocks += u64::try_from(got).unwrap_or(u64::MAX);
                if got != want {
                    let at = start.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
                    return Err(format!("block {at}: not adopted"));
                }
            }
        }
        Ok(())
    })();
    core.chain.flush_pipeline().map_err(|e| e.to_string())?;
    result.map(|()| done)
}

/// Writes `first..=last` to `dir` as EraE `noproofs` files (pre- and post-merge), and a
/// `checksums_sha256.txt` next to them. Returns the number of files. `network` names the files of
/// an Ethereum network; those of an XDC chain are named by its chain ID ([`xdc_network_name`]).
pub fn export_erae(
    core: &Core,
    network: &str,
    dir: &Path,
    first: u64,
    last: u64,
) -> Result<u64, String> {
    let network = if core.spec.ethereum_rules {
        Cow::Borrowed(network)
    } else {
        xdc_network_name(core.spec.chain_id)
    };
    let head = core.head().0;
    if first > last || last > head {
        return Err(format!(
            "export range {first}..={last} is not within 0..={head}"
        ));
    }
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (mut files, mut start) = (0u64, first);
    let mut sums = String::new();
    while start <= last {
        let end = (start - start % ERA + (ERA - 1)).min(last);
        let mut blocks = Vec::new();
        for n in start..=end {
            let hash = core
                .hist
                .read()
                .hash_at(n)
                .ok_or(format!("block {n} is not held"))?;
            let header = core
                .hist
                .read()
                .header_at(n)
                .map(std::borrow::Cow::into_owned)
                .ok_or(format!("header of block {n} is not held"))?;
            let (body, receipts) = core
                .records(n, hash)
                .ok_or(format!("body or receipts of block {n} are not held"))?;
            let td = if header.difficulty.is_zero() {
                None
            } else {
                Some(
                    core.td(n, hash)
                        .ok_or(format!("total difficulty of block {n} is not known"))?,
                )
            };
            blocks.push(erae::block_of(&header, &body, &receipts, td).map_err(|e| e.to_string())?);
        }
        let raw = erae::write(&blocks).map_err(|e| e.to_string())?;
        let last_hash = blocks
            .last()
            .map(|b| b.header.hash())
            .ok_or_else(|| "empty era".to_string())?;
        let name = erae::file_name(&network, start / ERA, last_hash);
        let path = dir.join(&name);
        fs::write(&path, &raw).map_err(|e| format!("{}: {e}", path.display()))?;
        sums.push_str(&erae::checksum_line(&raw, &name));
        sums.push('\n');
        files += 1;
        start = end + 1;
    }
    fs::write(checksums_path(dir), sums)
        .map_err(|e| format!("{}: {e}", checksums_path(dir).display()))?;
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdc_network_names_are_unique_and_hyphen_free() {
        let ids = [50, 51, 551, 5151, 5051, 5551, 2040, 5050, 99_999, 1337];
        let names = ids.map(xdc_network_name);
        assert_eq!(
            names,
            [
                "xdc",
                "apothem",
                "devnet551",
                "localnet",
                "qnet",
                "devnet",
                "net2040",
                "xdc5050",
                "xdc99999",
                "xdc1337"
            ]
        );
        for n in Network::ALL {
            let id = n.try_spec().expect("spec").chain_id;
            assert!(ids.contains(&id), "{} ({id})", n.name());
        }
        let mut all: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
        all.extend(xone_chainspec::EthereumNetwork::NAMES);
        all.push("ethereum");
        assert!(all.iter().all(|n| !n.contains('-')), "{all:?}");
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count, "{all:?}");
    }

    #[test]
    fn local_files_are_era1_in_era_order_and_accumulators_one_per_line() {
        let dir = std::env::temp_dir().join(format!("xone-era-history-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dir");
        for n in [
            "mainnet-00001-bb.era1",
            "mainnet-00000-aa.era1",
            "notes.txt",
        ] {
            fs::write(dir.join(n), b"").expect("file");
        }
        let names: Vec<_> = local_files(&dir)
            .expect("list")
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
            .collect();
        fs::write(dir.join("mainnet-00000-aabbccdd-noproofs.ere"), b"").expect("ere");
        fs::write(dir.join("mainnet-00001-bb.erae"), b"").expect("erae");
        assert_eq!(names, ["mainnet-00000-aa.era1", "mainnet-00001-bb.era1"]);
        let ere: Vec<_> = local_erae_files(&dir)
            .expect("ere list")
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
            .collect();
        assert_eq!(
            ere,
            [
                "mainnet-00000-aabbccdd-noproofs.ere",
                "mainnet-00001-bb.erae"
            ]
        );
        let acc = dir.join("acc.txt");
        let root = B256::repeat_byte(7);
        fs::write(&acc, format!("{root}\n\n  {root}  \n")).expect("acc");
        assert_eq!(accumulators(&acc).expect("parse"), vec![root, root]);
        fs::write(&acc, "zz\n").expect("acc");
        assert!(accumulators(&acc).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
