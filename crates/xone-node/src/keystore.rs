//! Keystore-directory management for `xone account` (geth `accountcmd.go`): the CLI's way to
//! `xone_signer::keystore_dir`, which ADR-010 section 10 lets only `xone-consensus` and `xone-node`
//! depend on. Paths and addresses go in and out; passwords are read here from their files and
//! never leave this module; only `sign_message` signs (EIP-191 text).

use std::path::{Path, PathBuf};

use alloy_primitives::{keccak256, Address, B256};
use xone_signer::{
    keystore_dir::{self, Kdf},
    local_keystore::read_password_file,
    Password,
};

/// An account file of the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub address: Address,
    pub path: PathBuf,
}

impl From<keystore_dir::Account> for Account {
    fn from(a: keystore_dir::Account) -> Self {
        Self {
            address: a.address,
            path: a.path,
        }
    }
}

fn kdf(light: bool) -> Kdf {
    if light {
        Kdf::Light
    } else {
        Kdf::Standard
    }
}

/// Where a password comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    /// The first line of a file (mode 0600): for automation.
    File(PathBuf),
    /// Typed at the controlling terminal without echo; with `confirm`, typed twice and compared.
    Terminal { confirm: bool },
}

impl PasswordSource {
    /// `--password FILE` when given; otherwise the terminal.
    pub fn from_flag(file: Option<&str>, confirm: bool) -> Self {
        file.map_or(Self::Terminal { confirm }, |f| Self::File(PathBuf::from(f)))
    }
}

fn password(src: &PasswordSource) -> Result<Password, String> {
    match src {
        PasswordSource::File(f) => read_password_file(f).map_err(|e| e.to_string()),
        PasswordSource::Terminal { confirm } => {
            let p = tty::read("Password: ")?;
            if *confirm {
                let again = tty::read("Repeat password: ")?;
                if *again != *p {
                    return Err("the two passwords differ; nothing written".into());
                }
            }
            Ok(Password::new(p.to_vec()))
        }
    }
}

/// Hidden password entry on the controlling terminal, with `stty` (no unsafe code). The terminal
/// is put in no-echo, non-canonical, no-signal mode so that Ctrl-C and Ctrl-D arrive as bytes and
/// cancel cleanly, and its previous mode is restored before returning, also on error.
mod tty {
    use std::{
        fs::{File, OpenOptions},
        io::{IsTerminal as _, Read as _, Write as _},
        process::{Command, Stdio},
    };

    /// A byte buffer cleared on drop.
    pub struct Secret(Vec<u8>);

    impl std::ops::Deref for Secret {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.0
        }
    }

    impl Drop for Secret {
        fn drop(&mut self) {
            self.0.fill(0);
            std::hint::black_box(&self.0);
        }
    }

    fn stty(tty: &File, args: &[&str]) -> Result<String, String> {
        let o = Command::new("stty")
            .args(args)
            .stdin(Stdio::from(tty.try_clone().map_err(|e| e.to_string())?))
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("stty: {e}"))?;
        if !o.status.success() {
            return Err(
                "stty failed: cannot hide input on this terminal; use --password FILE".into(),
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
    }

    pub fn read(prompt: &str) -> Result<Secret, String> {
        if !std::io::stdin().is_terminal() {
            return Err("no --password file and the input is not a terminal: pass --password FILE (mode 0600)".into());
        }
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| format!("/dev/tty: {e}; use --password FILE"))?;
        let saved = stty(&tty, &["-g"])?;
        stty(
            &tty,
            &["-echo", "-icanon", "-isig", "min", "1", "time", "0"],
        )?;
        let res = (|| {
            tty.write_all(prompt.as_bytes())
                .map_err(|e| e.to_string())?;
            tty.flush().map_err(|e| e.to_string())?;
            let mut buf = Secret(Vec::with_capacity(256));
            let mut b = [0u8; 1];
            loop {
                if tty.read(&mut b).map_err(|e| e.to_string())? == 0 {
                    return Err("terminal closed; nothing written".to_owned());
                }
                match b[0] {
                    b'\r' | b'\n' => return Ok(buf),
                    0x03 => return Err("cancelled; nothing written".to_owned()),
                    0x04 if buf.0.is_empty() => return Err("cancelled; nothing written".to_owned()),
                    0x7f | 0x08 => {
                        buf.0.pop();
                    }
                    c if buf.0.len() < 1024 => buf.0.push(c),
                    _ => return Err("password longer than 1024 bytes".to_owned()),
                }
            }
        })();
        let restored = stty(&tty, &[&saved]);
        let _ = tty.write_all(b"\n");
        restored?;
        res
    }
}

/// `account list`: the accounts of `dir` by path; nothing is decrypted.
pub fn list(dir: &Path) -> Result<Vec<Account>, String> {
    keystore_dir::list(dir)
        .map(|v| v.into_iter().map(Account::from).collect())
        .map_err(|e| e.to_string())
}

/// `account new`: a new key, encrypted with the password of `password_file`.
pub fn create(dir: &Path, password_file: &PasswordSource, light: bool) -> Result<Account, String> {
    keystore_dir::create(dir, &password(password_file)?, kdf(light))
        .map(Account::from)
        .map_err(|e| e.to_string())
}

/// `account import <keyfile>`: a hex private key file (mode 0600).
pub fn import(
    dir: &Path,
    keyfile: &Path,
    password_file: &PasswordSource,
    light: bool,
) -> Result<Account, String> {
    keystore_dir::import(dir, keyfile, &password(password_file)?, kdf(light))
        .map(Account::from)
        .map_err(|e| e.to_string())
}

/// `account update <address>`: re-encrypt with the new password.
pub fn update(
    dir: &Path,
    address: Address,
    password_file: &PasswordSource,
    new_password_file: &PasswordSource,
    light: bool,
) -> Result<Account, String> {
    keystore_dir::update(
        dir,
        address,
        &password(password_file)?,
        &password(new_password_file)?,
        kdf(light),
    )
    .map(Account::from)
    .map_err(|e| e.to_string())
}

/// The address field a keystore file claims, without decrypting.
fn claimed_address(json: &[u8]) -> Option<Address> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    let a = v.get("address")?.as_str()?;
    a.strip_prefix("0x").unwrap_or(a).parse().ok()
}

/// `account verify-backup`: decrypts the keystore file `file` in memory with the
/// password of `password_file` and returns the address of the key. Fails when the password is
/// wrong, when the file's own `address` field disagrees with the key, or when the key is not
/// `expect`. Nothing is written: no keystore file, no safety record, no transaction.
pub fn verify_backup(
    file: &Path,
    password_file: &PasswordSource,
    expect: Option<Address>,
) -> Result<Address, String> {
    let json = read_keystore(file)?;
    verify_bytes(file, &json, password_file, expect)
}

/// EIP-191 `personal_sign` digest (geth `accounts.TextHash`).
fn text_hash(msg: &[u8]) -> B256 {
    let mut b = format!("\x19Ethereum Signed Message:\n{}", msg.len()).into_bytes();
    b.extend_from_slice(msg);
    keccak256(b)
}

/// `account sign-message`: unlocks `file` in memory and signs `msg` as EIP-191 text. Returns the
/// signer address and the 65-byte `r || s || v` signature with `v` 27 or 28 (low S). Nothing is written.
pub fn sign_message(
    file: &Path,
    password_file: &PasswordSource,
    msg: &[u8],
) -> Result<(Address, [u8; 65]), String> {
    use xone_primitives::Signer as _;
    let json = read_keystore(file)?;
    let signer = xone_signer::local_keystore::decrypt(&json, &password(password_file)?)
        .map_err(|e| format!("{}: cannot unlock: {e}", file.display()))?;
    let sig = signer
        .sign(xone_primitives::Domain::PersonalMessage, &text_hash(msg))
        .map_err(|e| e.to_string())?;
    let mut out = [0u8; 65];
    out.copy_from_slice(&sig.bytes);
    out[64] += 27;
    Ok((signer.address(), out))
}

/// The keystore account as a signer, for CLI commands that sign transactions. The password is read
/// from its file here and does not leave this module.
pub fn local_signer(
    keystore: &Path,
    password_file: &Path,
) -> Result<(Address, impl xone_primitives::Signer), String> {
    let signer = xone_signer::local_keystore::load(keystore, password_file)
        .map_err(|e| format!("--keystore {}: {e}", keystore.display()))?;
    Ok((signer.address(), signer))
}

/// `xone pq register-candidate`: the candidate's keystore account as a signer. Unlike [`local_signer`],
/// a password file that cannot be read is reported as `--password`.
pub fn candidate_signer(
    keystore: &Path,
    password_file: &Path,
) -> Result<(Address, impl xone_primitives::Signer), String> {
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let named = |e: String| format!("--keystore {}: {e}", keystore.display());
    let json =
        xone_signer::read_secret_file(keystore, MAX_KEY_FILE).map_err(|e| named(e.to_string()))?;
    let signer =
        xone_signer::local_keystore::decrypt(&json, &pw).map_err(|e| named(e.to_string()))?;
    Ok((signer.address(), signer))
}

/// The most bytes read from a key file.
const MAX_KEY_FILE: u64 = 64 * 1024;

/// The algorithm id a PQ key file states. Nothing is decrypted.
pub fn pq_key_algorithm(path: &Path) -> Result<u16, String> {
    let raw = xone_signer::read_secret_file(path, MAX_KEY_FILE)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let v: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("{}: invalid JSON: {e}", path.display()))?;
    let alg = v
        .get("algorithm")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("{}: missing numeric 'algorithm' field", path.display()))?;
    u16::try_from(alg).map_err(|_| format!("{}: algorithm id out of u16 range", path.display()))
}

/// The public key a PQ key file states (`--pq-key`). Nothing is decrypted.
pub fn pq_key_public_key(path: &Path) -> Result<Vec<u8>, String> {
    let raw = xone_signer::read_secret_file(path, MAX_KEY_FILE)
        .map_err(|e| format!("--pq-key {}: {e}", path.display()))?;
    xone_signer::pq_keystore::stored_public_key(&raw)
        .map_err(|e| format!("--pq-key {}: {e}", path.display()))
}

/// The consensus PQ key of `path`, opened with the password of `password_file`.
#[cfg(feature = "pq-devnet")]
pub fn pq_open_key(
    path: &Path,
    password_file: &Path,
) -> Result<xone_consensus::v2::hybrid::PqKey, String> {
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    xone_consensus::v2::hybrid::PqKey::open(path, &pw)
}

/// What `xone pq derive-seed` may show of a derived seed: everything but the seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSeedReport {
    pub scheme: &'static str,
    pub algorithm_id: u16,
    pub path: String,
    pub fingerprint: [u8; 8],
    pub seed_bytes: usize,
    pub stateful: bool,
}

/// `xone pq derive-seed`: derives the ERC-8499 seed of `scheme` and `index` from the master seed in
/// `seed_file` (raw bytes, or hex with `0x`) and reports its public data. The derived seed is wiped
/// here. A stateful scheme needs the EIP-8559 `interchange` file.
pub fn pq_seed_report(
    seed_file: &str,
    scheme: &str,
    index: &str,
    interchange: Option<&str>,
) -> Result<PqSeedReport, String> {
    use xone_signer::pq_hkdf::{derive_for_restore, PqScheme};
    let raw = std::fs::read(seed_file).map_err(|e| format!("{seed_file}: {e}"))?;
    let trimmed = std::str::from_utf8(&raw).ok().map(str::trim);
    let seed: Vec<u8> = if let Some(s) = trimmed.and_then(|t| t.strip_prefix("0x")) {
        alloy_primitives::hex::decode(s).map_err(|e| format!("{seed_file}: invalid hex: {e}"))?
    } else {
        raw
    };
    let scheme = PqScheme::parse(scheme).map_err(|e| e.to_string())?;
    let index: u32 = index
        .parse()
        .map_err(|_| "--index must be a u32".to_string())?;
    let interchange = interchange
        .map(|p| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}")))
        .transpose()?;
    let d = derive_for_restore(&seed, scheme, index, interchange.as_deref())
        .map_err(|e| e.to_string())?;
    Ok(PqSeedReport {
        scheme: d.scheme.name(),
        algorithm_id: d.scheme.algorithm_id(),
        path: d.path,
        fingerprint: d.fingerprint,
        seed_bytes: d.seed.len(),
        stateful: d.scheme.is_stateful(),
    })
}

/// `xone pq convert`: the `xone-pq-1` key file `in_path` rewritten as `xone-pq-2` under the same
/// password (light or standard scrypt), after the MAC and the ML-DSA-65 pair check. The password
/// file is read first; an error names the flag it belongs to (`--password` or `--in`).
#[cfg(feature = "pq-devnet")]
pub fn pq_convert_key_file(
    in_path: &Path,
    password_file: &Path,
    light: bool,
) -> Result<String, String> {
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let inp = in_path.display();
    let json = std::fs::read(in_path).map_err(|e| format!("--in {inp}: {e}"))?;
    xone_consensus::v2::hybrid::convert_key_file(&json, &pw, kdf(light))
        .map_err(|e| format!("--in {inp}: {e}"))
}

/// `xone pq register`: the seal, vote and timeout key files `<prefix>-seal.json`,
/// `<prefix>-vote.json` and `<prefix>-timeout.json`, opened under one password, each with its
/// role, in that order.
#[cfg(feature = "pq-devnet")]
pub fn pq_open_role_keys(
    password_file: &Path,
    prefix: &str,
) -> Result<
    Vec<(
        xone_primitives::pq_registry::Role,
        xone_consensus::v2::hybrid::PqKey,
    )>,
    String,
> {
    use xone_primitives::pq_registry::Role;
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    [
        (Role::Seal, "seal"),
        (Role::Vote, "vote"),
        (Role::Timeout, "timeout"),
    ]
    .into_iter()
    .map(|(role, name)| {
        let path = PathBuf::from(format!("{prefix}-{name}.json"));
        Ok((role, xone_consensus::v2::hybrid::PqKey::open(&path, &pw)?))
    })
    .collect()
}

/// [`pq_open_role_keys`] of the `<prefix>-seal.json` file that `--pq.keyfile` names.
#[cfg(feature = "pq-devnet")]
pub fn pq_open_role_keys_of(
    password_file: &Path,
    seal_key_file: &str,
) -> Result<
    Vec<(
        xone_primitives::pq_registry::Role,
        xone_consensus::v2::hybrid::PqKey,
    )>,
    String,
> {
    let prefix = seal_key_file
        .strip_suffix("-seal.json")
        .ok_or_else(|| format!("--pq.keyfile {seal_key_file}: not a <prefix>-seal.json file"))?;
    pq_open_role_keys(password_file, prefix)
}

/// The role file names of `xone pq keygen` and `xone pq register`, in registry role order.
#[cfg(feature = "pq-devnet")]
pub const PQ_ROLE_NAMES: [&str; 3] = ["seal", "vote", "timeout"];

/// `xone pq keygen`: three new ML-DSA-65 keys, one per role, each from its own seed of the
/// operating-system random source, written as `<prefix>-seal.json`, `<prefix>-vote.json` and
/// `<prefix>-timeout.json` (`xone-pq-2`, mode 0600) under the password of `password_file`.
/// No file is written when any of the three is already there, and a failed write removes the files
/// this call made ([`write_new_files`]). Returns each path and the keccak256 of its public key; no
/// seed and no password leave this function.
#[cfg(feature = "pq-devnet")]
pub fn pq_keygen_role_files(
    password_file: &Path,
    prefix: &str,
    light: bool,
) -> Result<Vec<(PathBuf, B256)>, String> {
    pq_keygen_role_files_for(
        xone_consensus::v2::hybrid::ML_DSA_65,
        password_file,
        prefix,
        light,
    )
}

/// [`pq_keygen_role_files`] for the hybrid consensus scheme `id`: ML-DSA-65 (`0x0002`) or ML-DSA-87
/// (`0x0003`, the `ecdsa+mldsa87` pair). Any other id is refused before a file is written.
#[cfg(feature = "pq-devnet")]
pub fn pq_keygen_role_files_for(
    id: u16,
    password_file: &Path,
    prefix: &str,
    light: bool,
) -> Result<Vec<(PathBuf, B256)>, String> {
    if xone_consensus::v2::hybrid::PqKey::from_seed_for(id, &[0; 32]).is_none() {
        return Err(format!(
            "PQ id {id:#06x} is not a hybrid consensus scheme (ML-DSA-65 or ML-DSA-87)"
        ));
    }
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let paths: Vec<PathBuf> = PQ_ROLE_NAMES
        .iter()
        .map(|name| PathBuf::from(format!("{prefix}-{name}.json")))
        .collect();
    if let Some(p) = paths.iter().find(|p| p.symlink_metadata().is_ok()) {
        return Err(format!("--out {}: the file is already there", p.display()));
    }
    let mut files = Vec::with_capacity(paths.len());
    for path in &paths {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|e| format!("no system randomness: {e}"))?;
        let (json, public_key) =
            xone_consensus::v2::hybrid::new_key_file_for(id, &seed, &pw, kdf(light))?;
        files.push((path, json, keccak256(&public_key)));
    }
    let bodies: Vec<(PathBuf, String)> = files
        .iter()
        .map(|(path, json, _)| ((*path).clone(), json.clone()))
        .collect();
    write_new_files(&bodies)?;
    Ok(files
        .into_iter()
        .map(|(path, _, hash)| (path.clone(), hash))
        .collect())
}

/// Writes each body as a new file at mode 0600, in order, then syncs the directory. A file that is
/// already there (a symlink included) is an error, never replaced. When any step fails, the files
/// this call made are removed again, so a failed run leaves nothing that blocks the next one and
/// no key whose hash was never shown.
pub fn write_new_files(files: &[(PathBuf, String)]) -> Result<(), String> {
    let raw: Vec<(PathBuf, Vec<u8>)> = files
        .iter()
        .map(|(p, s)| (p.clone(), s.as_bytes().to_vec()))
        .collect();
    write_new_bytes(&raw)
}

/// Writes each byte buffer as a new file at mode 0600, in order, then syncs the directory. A file
/// that is already there (a symlink included) is an error, never replaced. When any step fails,
/// the files this call made are removed again so a failed run leaves nothing behind.
pub fn write_new_bytes(files: &[(PathBuf, Vec<u8>)]) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut made: Vec<&Path> = Vec::with_capacity(files.len());
    let written = (|| -> Result<(), String> {
        for (path, body) in files {
            let shown = path.display();
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("--out {shown}: {e}"))?;
            made.push(path);
            f.write_all(body)
                .and_then(|()| f.sync_all())
                .map_err(|e| format!("--out {shown}: {e}"))?;
        }
        Ok(())
    })();
    if written.is_err() {
        for path in made {
            let _ = std::fs::remove_file(path);
        }
        return written;
    }
    // the directory entries too: after a crash a synced file can still be missing from its directory
    let dir = files
        .first()
        .and_then(|(p, _)| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// `account verify-message`: whether `sig` (65 bytes, `v` 27 or 28, low S) over EIP-191 text `msg`
/// recovers `address`.
pub fn verify_message(address: Address, sig: &[u8], msg: &[u8]) -> Result<bool, String> {
    if sig.len() != 65 || !matches!(sig[64], 27 | 28) {
        return Err("signature must be 65 bytes with v 27 or 28".into());
    }
    if alloy_primitives::U256::from_be_slice(&sig[32..64]) > xone_primitives::SECP256K1_HALF_N {
        return Err("signature has a high S".into());
    }
    let mut s = sig.to_vec();
    s[64] -= 27;
    let got = xone_primitives::ecrecover(&text_hash(msg), &s).map_err(|e| e.to_string())?;
    Ok(got == address)
}

/// A keystore file read once through one handle: a regular file of at most 64 KiB.
fn read_keystore(file: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    const MAX: u64 = 64 * 1024;
    let bad = || {
        format!(
            "{}: not a keystore file (a regular file up to 64 KiB)",
            file.display()
        )
    };
    // checked before the open too, so a FIFO or device is refused without blocking on it
    let pre = std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if !pre.is_file() || pre.len() > MAX {
        return Err(bad());
    }
    let f = std::fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if !meta.is_file() || meta.len() > MAX {
        return Err(bad());
    }
    let mut raw = Vec::new();
    f.take(MAX + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if u64::try_from(raw.len()).map_or(true, |n| n > MAX) {
        return Err(bad());
    }
    Ok(raw)
}

/// [`verify_backup`] on bytes already read, so a caller can install exactly what was checked.
/// `file` names the source in messages only.
fn verify_bytes(
    file: &Path,
    json: &[u8],
    password_file: &PasswordSource,
    expect: Option<Address>,
) -> Result<Address, String> {
    let signer = xone_signer::local_keystore::decrypt(json, &password(password_file)?)
        .map_err(|e| format!("{}: cannot unlock: {e}", file.display()))?;
    let got = signer.address();
    drop(signer);
    if let Some(c) = claimed_address(json) {
        if c != got {
            return Err(format!(
                "{}: the file says {} but the key is {}",
                file.display(),
                c.to_checksum(None),
                got.to_checksum(None)
            ));
        }
    }
    if let Some(e) = expect {
        if e != got {
            return Err(format!(
                "{}: the key is {}, not the expected {}",
                file.display(),
                got.to_checksum(None),
                e.to_checksum(None)
            ));
        }
    }
    Ok(got)
}

/// `account import-keystore`: copies an existing encrypted V3 keystore file into `dir`
/// byte for byte, after checking that it unlocks with the password of `password_file` and that
/// its address field matches the key (no raw key is ever written or needed). Refuses an address
/// `dir` already holds. The copy is written as a hidden temporary file with mode 0600, synced,
/// and renamed to the geth file name, then `dir` is synced, so a failure leaves `dir` unchanged
/// and a power cut cannot lose the file (`keystore_dir::install`).
pub fn import_keystore(
    dir: &Path,
    file: &Path,
    password_file: &PasswordSource,
) -> Result<Account, String> {
    // one read; the bytes checked are the bytes installed
    let raw = read_keystore(file)?;
    let address = verify_bytes(file, &raw, password_file, None)?;
    if list(dir)?.iter().any(|a| a.address == address) {
        return Err(format!(
            "{} is already in {}; nothing imported",
            address.to_checksum(None),
            dir.display()
        ));
    }
    let a =
        keystore_dir::install(dir, &raw, address).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(Account {
        address,
        path: a.path,
    })
}

/// An unsigned transaction as `eth_signTransaction` takes it.
#[cfg(feature = "ledger")]
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UnsignedTx {
    from: Option<Address>,
    to: Option<Address>,
    nonce: alloy_primitives::U256,
    gas: alloy_primitives::U256,
    gas_price: Option<alloy_primitives::U256>,
    max_fee_per_gas: Option<alloy_primitives::U256>,
    max_priority_fee_per_gas: Option<alloy_primitives::U256>,
    #[serde(default)]
    value: alloy_primitives::U256,
    #[serde(alias = "input", default)]
    data: alloy_primitives::Bytes,
    chain_id: alloy_primitives::U256,
    access_list: Option<Vec<serde_json::Value>>,
}

/// The RLP list of `fields`.
#[cfg(feature = "ledger")]
fn rlp_list(fields: &[&dyn alloy_rlp::Encodable]) -> Vec<u8> {
    let mut body = Vec::new();
    for f in fields {
        f.encode(&mut body);
    }
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    out
}

/// Sign the JSON transaction `json` on the device at `path` and return the raw signed
/// transaction (ready for `eth_sendRawTransaction`) and its hash. The recovered signer must
/// equal the device address (and `from`, when given); otherwise nothing is returned.
///
/// Signing payloads, as the Ledger app-ethereum doc/ethapp.adoc "SIGN ETH TRANSACTION" takes
/// them (the app parses the RLP itself): legacy is the EIP-155 list `[nonce, gasprice,
/// gaslimit, to, value, data, chainid, 0, 0]`; EIP-1559 is `0x02 || rlp([chainid, nonce,
/// maxpriorityfee, maxfee, gaslimit, to, value, data, accesslist])`. The signed forms replace
/// `chainid, 0, 0` by `v, r, s` (legacy) or append `yparity, r, s` (EIP-1559).
#[cfg(feature = "ledger")]
pub fn ledger_sign_with<T: xone_signer::ledger::Transport>(
    ledger: &mut xone_signer::ledger::Ledger<T>,
    path: &[u32],
    json: &str,
) -> Result<(Vec<u8>, alloy_primitives::B256), String> {
    use alloy_primitives::{keccak256, TxKind, U256};
    let t: UnsignedTx = serde_json::from_str(json).map_err(|e| format!("transaction: {e}"))?;
    if t.access_list.is_some_and(|a| !a.is_empty()) {
        return Err("transaction: a non-empty accessList is not supported".into());
    }
    let n128 =
        |v: U256, w: &str| u128::try_from(v).map_err(|_| format!("transaction: {w} too large"));
    let n64 =
        |v: U256, w: &str| u64::try_from(v).map_err(|_| format!("transaction: {w} too large"));
    let chain = n64(t.chain_id, "chainId")?;
    let (nonce, gas) = (n64(t.nonce, "nonce")?, n64(t.gas, "gas")?);
    let to = t.to.map_or(TxKind::Create, TxKind::Call);
    let (value, data) = (t.value, &t.data);
    let legacy = match (t.gas_price, t.max_fee_per_gas, t.max_priority_fee_per_gas) {
        (Some(_), None, None) => true,
        (None, Some(_), Some(_)) => false,
        _ => {
            return Err("transaction: give gasPrice (legacy) or maxFeePerGas with \
                        maxPriorityFeePerGas (EIP-1559)"
                .into())
        }
    };
    let fee = n128(t.max_fee_per_gas.or(t.gas_price).unwrap_or_default(), "fee")?;
    let tip = n128(
        t.max_priority_fee_per_gas.unwrap_or_default(),
        "priority fee",
    )?;
    let dev = ledger.address(path, false).map_err(|e| e.to_string())?;
    if t.from.is_some_and(|f| f != dev) {
        return Err(format!("transaction from is not the device address {dev}"));
    }
    let (payload, legacy_chain) = if legacy {
        let p = rlp_list(&[&nonce, &fee, &gas, &to, &value, data, &chain, &0u8, &0u8]);
        (p, Some(chain))
    } else {
        let mut p = vec![2u8];
        p.extend(rlp_list(&[
            &chain,
            &nonce,
            &tip,
            &fee,
            &gas,
            &to,
            &value,
            data,
            &Vec::<Address>::new(),
        ]));
        (p, None)
    };
    let sig = ledger
        .sign_transaction(path, &payload, legacy_chain)
        .map_err(|e| e.to_string())?;
    let (r, s) = (U256::from_be_bytes(sig.r.0), U256::from_be_bytes(sig.s.0));
    let raw = if legacy {
        let v = chain * 2 + 35 + u64::from(sig.parity);
        rlp_list(&[&nonce, &fee, &gas, &to, &value, data, &v, &r, &s])
    } else {
        let mut p = vec![2u8];
        p.extend(rlp_list(&[
            &chain,
            &nonce,
            &tip,
            &fee,
            &gas,
            &to,
            &value,
            data,
            &Vec::<Address>::new(),
            &sig.parity,
            &r,
            &s,
        ]));
        p
    };
    // The node's own decoder recovers the signer (and checks chain id and low s).
    let signer = xone_executor::tx::decode(&raw, chain)
        .map_err(|e| format!("signed transaction does not decode: {e:?}"))?
        .from;
    if signer != dev {
        return Err(format!(
            "signature recovers {signer}, not the device address {dev}: not printing"
        ));
    }
    Ok((raw.clone(), keccak256(&raw)))
}

/// Address of the Ledger account at `path` (`m/44'/60'/0'/0/N`), shown for confirmation on the
/// device. Needs the `ledger` feature and a Linux hidraw device.
pub fn ledger_address(path: &str) -> Result<Address, String> {
    #[cfg(feature = "ledger")]
    {
        use xone_signer::{
            ledger::{parse_path, Ledger},
            ledger_hid::HidTransport,
        };
        let path = parse_path(path).map_err(|e| e.to_string())?;
        let t = HidTransport::open().map_err(|e| e.to_string())?;
        Ledger::new(t)
            .address(&path, true)
            .map_err(|e| e.to_string())
    }
    #[cfg(not(feature = "ledger"))]
    {
        let _ = path;
        Err("this build has no Ledger support: rebuild with --features ledger".into())
    }
}

/// Sign a JSON transaction on the Ledger at `path`; see [`ledger_sign_with`].
pub fn ledger_sign(path: &str, json: &str) -> Result<(Vec<u8>, alloy_primitives::B256), String> {
    #[cfg(feature = "ledger")]
    {
        use xone_signer::{
            ledger::{parse_path, Ledger},
            ledger_hid::HidTransport,
        };
        let path = parse_path(path).map_err(|e| e.to_string())?;
        let t = HidTransport::open().map_err(|e| e.to_string())?;
        ledger_sign_with(&mut Ledger::new(t), &path, json)
    }
    #[cfg(not(feature = "ledger"))]
    {
        let _ = (path, json);
        Err("this build has no Ledger support: rebuild with --features ledger".into())
    }
}

#[cfg(all(test, feature = "ledger"))]
mod ledger_sign_tests;

/// `xone pq leansig-rotate`: the validator's current ML-DSA candidate key `<prefix>-seal.json` and a
/// leanSig `0x0017` key `<prefix>-leansig.json` over leaves `first..=last` (the node loads that file
/// beside the role keys). An existing leanSig file is opened, never overwritten; a new one is made
/// from the operating-system random source, mode 0600, read back with its key pair check.
#[cfg(feature = "pq-devnet")]
pub fn leansig_rotation_keys(
    prefix: &str,
    password_file: &Path,
    (first, last): (u32, u32),
    light: bool,
) -> Result<
    (
        PathBuf,
        xone_consensus::v2::hybrid::PqKey,
        xone_consensus::v2::hybrid::LeanSigKey,
    ),
    String,
> {
    use xone_consensus::v2::hybrid::{LeanSigKey, PqKey};
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let owner = PqKey::open(Path::new(&format!("{prefix}-seal.json")), &pw)?;
    let out = PathBuf::from(format!("{prefix}-leansig.json"));
    if !out.is_file() {
        new_leansig_key_file(&out, &pw, (first, last), light)?;
    }
    let key = LeanSigKey::open(&out, &pw)?;
    Ok((out, owner, key))
}

/// `xone pq leansig-rotate --auth leansig`: the current leanSig key `<prefix>-leansig.json` on a
/// scratch copy of its cache (the running node's cache stays where it is; the copy goes when the
/// guard drops) and the next key `out` (default `<prefix>-leansig-next.json`). An existing next
/// key is opened, never overwritten; a new one is made from the operating-system random source,
/// mode 0600, with its cache. The next key must be another file than the current one.
#[cfg(feature = "pq-devnet")]
pub fn leansig_self_rotation_keys(
    prefix: &str,
    out: &Path,
    password_file: &Path,
    (first, last): (u32, u32),
    light: bool,
) -> Result<
    (
        xone_consensus::v2::hybrid::ScratchLeanSigKey,
        xone_consensus::v2::hybrid::LeanSigKey,
    ),
    String,
> {
    use xone_consensus::v2::hybrid::LeanSigKey;
    let current = PathBuf::from(format!("{prefix}-leansig.json"));
    if out == current {
        return Err(
            "--out is the current leanSig key file: the next key needs its own file".into(),
        );
    }
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let old = LeanSigKey::open_scratch(&current, &pw)?;
    let new = match out.is_file() {
        true => LeanSigKey::open(out, &pw)?,
        false => new_leansig_key_file(out, &pw, (first, last), light)?,
    };
    Ok((old, new))
}

/// A new leanSig `0x0017` key over leaves `first..=last` from the operating-system random source,
/// written to `out` as an `xone-pq-2` keystore under `pw` (mode 0600, never over an existing file).
/// Returns the key it built, so the caller does not hash every leaf a second time.
#[cfg(feature = "pq-devnet")]
pub fn new_leansig_key_file(
    out: &Path,
    pw: &xone_signer::Password,
    range: (u32, u32),
    light: bool,
) -> Result<xone_consensus::v2::hybrid::LeanSigKey, String> {
    new_lean_key_file(xone_consensus::v2::hybrid::Lean::V06, out, pw, range, light)
}

/// [`new_leansig_key_file`] for the leanSig scheme `lane` (`0x0017` or `0x0018`).
#[cfg(feature = "pq-devnet")]
pub fn new_lean_key_file(
    lane: xone_consensus::v2::hybrid::Lean,
    out: &Path,
    pw: &xone_signer::Password,
    (first, last): (u32, u32),
    light: bool,
) -> Result<xone_consensus::v2::hybrid::LeanSigKey, String> {
    use std::io::{Read as _, Write as _};
    use xone_consensus::v2::hybrid::LeanSigKey;
    let mut secret = zeroize::Zeroizing::new([0u8; 40]);
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut secret[..32]))
        .map_err(|e| format!("random: {e}"))?;
    secret[32..36].copy_from_slice(&first.to_be_bytes());
    secret[36..40].copy_from_slice(&last.to_be_bytes());
    // through the key cache beside the file: the first start of a node loads it, it does not hash
    // every leaf again (minutes for 2^20 leaves and more)
    let key = LeanSigKey::from_secret_cached_of(lane, &secret[..], &LeanSigKey::cache_path(out))
        .ok_or("leanSig key build failed")?;
    let kdf = match light {
        true => xone_signer::keystore_dir::Kdf::Light,
        false => xone_signer::keystore_dir::Kdf::Standard,
    };
    let json = xone_signer::pq_keystore::encrypt(lane.id(), &secret[..], key.public_key(), pw, kdf)
        .map_err(|e| e.to_string())?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(out).map_err(|e| format!("{}: {e}", out.display()))?;
    f.write_all(json.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(key)
}

/// `xone pq mldsa-rotate`: the validator's current ML-DSA candidate key `<dir>/<name>-seal.json`
/// and a fresh ML-DSA-65 candidate key of the same file name in `out_dir`, beside copies of the
/// current `-vote.json` and `-timeout.json` siblings, so a node pointed at the new seal file finds
/// its role keys. An existing new key is opened, never overwritten; a new one is made from the
/// operating-system random source, mode 0600. The new key must differ from the current one.
#[cfg(feature = "pq-devnet")]
pub fn mldsa_rotation_keys(
    seal: &Path,
    out_dir: &Path,
    password_file: &Path,
    light: bool,
) -> Result<
    (
        PathBuf,
        xone_consensus::v2::hybrid::PqKey,
        xone_consensus::v2::hybrid::PqKey,
    ),
    String,
> {
    use xone_consensus::v2::hybrid::{new_key_file_for, PqKey, ML_DSA_65};
    let name = seal
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| n.ends_with("-seal.json"))
        .ok_or("--pq.keyfile must be the <prefix>-seal.json key")?;
    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let owner = PqKey::open(seal, &pw)?;
    let out = out_dir.join(name);
    if out.symlink_metadata().is_err() {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|e| format!("no system randomness: {e}"))?;
        let (json, _) = new_key_file_for(ML_DSA_65, &seed, &pw, kdf(light))?;
        let mut files = vec![(out.clone(), json)];
        for role in ["vote", "timeout"] {
            let from = seal.with_file_name(name.replace("-seal.json", &format!("-{role}.json")));
            let to = out_dir.join(from.file_name().unwrap_or_default());
            if from.is_file() && to.symlink_metadata().is_err() {
                let body = std::fs::read_to_string(&from)
                    .map_err(|e| format!("{}: {e}", from.display()))?;
                files.push((to, body));
            }
        }
        write_new_files(&files)?;
    }
    let new = PqKey::open(&out, &pw)?;
    if new.public_key() == owner.public_key() {
        return Err(format!("{}: the same key as --pq.keyfile", out.display()));
    }
    Ok((out, owner, new))
}
