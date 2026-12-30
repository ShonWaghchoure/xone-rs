//! `xone pq profile-keygen` (lab builds only, `pq-profiles-lab`): the arguments and the output. The keys
//! are made in `xone_node::pq_profile_keygen` (ADR-010 section 10).

use std::path::Path;

use clap::ArgMatches;
use xone_node::pq_profile_keygen::{generate_keys, Bind, Opts};

pub fn profile_keygen(m: &ArgMatches) -> Result<(), String> {
    let num = |k: &str| -> Result<u64, String> {
        m.get_one::<String>(k)
            .ok_or(format!("--{k} is required"))?
            .parse::<u64>()
            .map_err(|_| format!("--{k}: not a number"))
    };
    let pair = m.get_one::<String>("pair").ok_or("--pair is required")?;
    let n = num("validators")?;
    let out = Path::new(m.get_one::<String>("out").ok_or("--out is required")?);
    let (leaves, first) = (num("leaves")?, num("first-leaf")?);
    let chain_id = num("chain-id")?;
    let profile_id = u32::try_from(num("profile-id")?).map_err(|_| "--profile-id: below 2^32")?;
    let keysets = num("keysets")?;
    if !(1..=16).contains(&keysets) {
        return Err("--keysets: 1 to 16".into());
    }
    let bind = Bind {
        chain_id,
        profile_id,
        keysets,
    };
    let jobs = usize::try_from(num("jobs")?).map_err(|_| "--jobs: too large")?;
    if !(1..=64).contains(&jobs) {
        return Err("--jobs: 1 to 64".into());
    }
    let key_threads =
        usize::try_from(num("key-threads")?).map_err(|_| "--key-threads: too large")?;
    if !(1..=256).contains(&key_threads) {
        return Err("--key-threads: 1 to 256".into());
    }
    let opts = Opts::new(jobs, key_threads, m.get_flag("resume"));
    let rows = generate_keys(pair, n, out, leaves, first, bind, opts)?;
    for r in &rows {
        println!("{r}");
    }
    println!(
        "{}: {n} validators, pair {pair}; manifest.json is public, the rest is secret",
        out.display()
    );
    Ok(())
}
