#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "integration test: a panic is the failure report"
)]
//! `xone pq derive-seed`, `register-candidate`, `signer` and `account-keygen` as processes: the
//! output, the error text and which check fails first. The key handling of these commands is in
//! `xone-node` (ADR-010 section 10); what an operator sees must not depend on where it is.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Command;

/// One disposable directory with the files a case needs.
struct Dir(tempfile::TempDir);

impl Dir {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn path(&self, name: &str) -> String {
        self.0.path().join(name).to_str().unwrap().to_string()
    }
    /// A 0600 file.
    fn file(&self, name: &str, body: &[u8]) -> String {
        let f = self.path(name);
        std::fs::write(&f, body).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        f
    }
    /// A light keystore v3 file under `password`, and its address.
    fn keystore(&self, password: &str) -> (String, String) {
        let pw = xone_node::keystore::PasswordSource::File(PathBuf::from(password));
        let a = xone_node::keystore::create(&self.0.path().join("ks"), &pw, true).unwrap();
        (
            a.path.to_str().unwrap().to_string(),
            format!("{:#x}", a.address),
        )
    }
}

fn pq(args: &[&str]) -> Result<String, String> {
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .arg("pq")
        .args(args)
        .output()
        .unwrap();
    if o.status.success() {
        return Ok(String::from_utf8(o.stdout).unwrap());
    }
    assert_eq!(o.status.code(), Some(1));
    let prefix = format!("xone pq {}: ", args[0]);
    let e = String::from_utf8(o.stderr).unwrap();
    // a build with logging may print other lines first
    let line = e.lines().find_map(|l| l.strip_prefix(&prefix));
    Err(line.unwrap_or_else(|| panic!("{e}")).to_string())
}

const SEED: &str = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// The report has the public fields only, and a raw seed file is the same seed as its hex form.
#[test]
fn derive_seed_prints_the_public_report() {
    let d = Dir::new();
    let hex = d.file("seed.hex", format!("{SEED}\n").as_bytes());
    let raw = d.file("seed.raw", &(0u8..32).collect::<Vec<_>>());
    let want = r#"{"algorithmId":"0x0002","fingerprint":"0x70c630ad3e42db98","path":"m/5326/3600/7/0/2","scheme":"ML-DSA-65","seedBytes":32,"stateful":false}"#;
    for f in [&hex, &raw] {
        let out = pq(&["derive-seed", "--seed-file", f, "--index", "7"]).unwrap();
        assert_eq!(out, format!("{want}\n"));
    }
    let out = pq(&[
        "derive-seed",
        "--seed-file",
        &hex,
        "--scheme",
        "SLH-DSA-128s",
    ])
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["scheme"], "SLH-DSA-128s");
    assert_eq!(v["algorithmId"], "0x0004");
    assert_eq!(v["seedBytes"], 48);
}

/// Each case leaves every later check failing too, so the text shows which one runs first: the seed
/// file, its hex, the scheme, the index, the interchange file, then the derivation.
#[test]
fn derive_seed_checks_in_order() {
    let d = Dir::new();
    let (good, bad_hex) = (d.file("good", SEED.as_bytes()), d.file("bad", b"0xzz"));
    let short = d.file("short", b"0x0102");
    let (none, ic) = (d.path("none"), d.path("no-interchange"));
    let run = |seed: &str, scheme: &str, index: &str, interchange: Option<&str>| {
        let mut a = vec!["derive-seed", "--seed-file", seed, "--scheme", scheme];
        a.extend(["--index", index]);
        a.extend(interchange.iter().flat_map(|i| ["--interchange", *i]));
        pq(&a).unwrap_err()
    };
    let missing = "No such file or directory (os error 2)";
    assert_eq!(
        run(&none, "x", "x", Some(&ic)),
        format!("{none}: {missing}")
    );
    let e = run(&bad_hex, "x", "x", Some(&ic));
    assert!(e.starts_with(&format!("{bad_hex}: invalid hex: ")), "{e}");
    assert_eq!(
        run(&good, "x", "x", Some(&ic)),
        "unknown PQ scheme: x".to_string()
    );
    assert_eq!(
        run(&good, "lean-xmss", "x", Some(&ic)),
        "--index must be a u32"
    );
    assert_eq!(
        run(&short, "lean-xmss", "0", Some(&ic)),
        format!("{ic}: {missing}")
    );
    let e = run(&short, "lean-xmss", "0", None);
    assert!(
        e.starts_with("refused seed-only restore for stateful scheme leanXMSS: "),
        "{e}"
    );
    assert_eq!(
        run(&short, "ml-dsa-65", "0", None),
        "seed must be at least 16 bytes (got 2)"
    );
}

/// The password file, the ECDSA keystore, the chain id, then the PQ key file. The password error names
/// `--password`, not `--keystore`.
#[test]
fn register_candidate_checks_in_order() {
    let d = Dir::new();
    let pw = d.file("pw", b"test-password\n");
    let wrong = d.file("wrong", b"wrong\n");
    let open = d.file("open", b"test-password\n");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (ks, _) = d.keystore(&pw);
    let none = d.path("none");
    let run = |ks: &str, pw: &str, key: &str, chain: Option<&str>| {
        let mut a = vec!["register-candidate", "--keystore", ks, "--password", pw];
        a.extend(["--pq-key", key]);
        a.extend(chain.iter().flat_map(|c| ["--chain-id", *c]));
        pq(&a).unwrap_err()
    };
    let io = |f: &str| format!("{f}: i/o error: entity not found");
    let no_ks = d.path("no-ks");
    assert_eq!(
        run(&no_ks, &none, &none, None),
        format!("--password: {}", io(&none))
    );
    assert_eq!(
        run(&no_ks, &open, &none, None),
        format!("--password: {open}: mode 644 is wider than 0600")
    );
    assert_eq!(
        run(&no_ks, &pw, &none, None),
        format!("--keystore {no_ks}: {}", io(&no_ks))
    );
    let dir = d.0.path().to_str().unwrap();
    assert_eq!(
        run(dir, &pw, &none, None),
        format!("--keystore {dir}: {dir}: not a regular file, or larger than 65536 bytes")
    );
    assert_eq!(
        run(&ks, &wrong, &none, None),
        format!("--keystore {ks}: wrong password (MAC mismatch)")
    );
    assert_eq!(
        run(&ks, &pw, &none, None),
        "--chain-id is required when --rpc is not set"
    );
    // this error names the file twice
    assert_eq!(
        run(&ks, &pw, &none, Some("551")),
        format!("{none}: {}", io(&none))
    );
    let key = |name: &str, body: &str| d.file(name, body.as_bytes());
    let text = key("text", "not json");
    let e = run(&ks, &pw, &text, Some("551"));
    assert!(e.starts_with(&format!("{text}: invalid JSON: ")), "{e}");
    let f = key("no-alg", "{}");
    assert_eq!(
        run(&ks, &pw, &f, Some("551")),
        format!("{f}: missing numeric 'algorithm' field")
    );
    let f = key("big-alg", r#"{"algorithm":65536}"#);
    assert_eq!(
        run(&ks, &pw, &f, Some("551")),
        format!("{f}: algorithm id out of u16 range")
    );
    let f = key("no-label", r#"{"algorithm":2}"#);
    assert_eq!(
        run(&ks, &pw, &f, Some("551")),
        format!("--pq-key {f}: malformed keystore: PQ keystore JSON")
    );
}

/// A PQ key file with a public label only: enough to reach the signing step of a build.
#[cfg(not(feature = "pq-profiles-lab"))]
fn labelled(d: &Dir, algorithm: u16) -> String {
    let gp5 = include_str!("../../../crates/xone-consensus/tests/data/gp5-pq1-seal.json");
    let mut v: serde_json::Value = serde_json::from_str(gp5).unwrap();
    v["algorithm"] = algorithm.into();
    d.file(&format!("key-{algorithm}"), v.to_string().as_bytes())
}

/// An XMSS key needs the lab build, and any PQ key needs `pq-devnet`; neither reads the PQ password.
#[cfg(not(feature = "pq-profiles-lab"))]
#[test]
fn register_candidate_names_the_missing_build_feature() {
    let d = Dir::new();
    let pw = d.file("pw", b"test-password\n");
    let (ks, _) = d.keystore(&pw);
    let none = d.path("none");
    let run = |key: &str| {
        let a = ["register-candidate", "--keystore", &ks, "--password", &pw];
        let b = ["--pq-key", key, "--pq-password", &none, "--chain-id", "551"];
        pq(&[&a[..], &b[..]].concat()).unwrap_err()
    };
    assert_eq!(
        run(&labelled(&d, 0x16)),
        "XMSS/leanSig PoP signing requires --features pq-profiles-lab"
    );
    let e = run(&labelled(&d, 2));
    if cfg!(feature = "pq-devnet") {
        assert_eq!(
            e,
            format!("--password: {none}: i/o error: entity not found")
        );
    } else {
        assert_eq!(e, "unsupported candidate PQ scheme 0x0002 in this build");
    }
}

#[cfg(not(feature = "pq-devnet"))]
#[test]
fn the_key_commands_need_the_pq_devnet_feature() {
    let d = Dir::new();
    let f = d.path("none");
    let keys = ["--keystore", &f, "--password", &f, "--pq.keyfile", &f];
    let rest = ["--socket", &f, "--state-dir", &f, "--chainid", "5051"];
    assert_eq!(
        pq(&[&["signer"][..], &keys, &rest].concat()).unwrap_err(),
        "this build has no pq-devnet feature"
    );
}

#[cfg(feature = "pq-devnet")]
mod devnet {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::process::{Child, Stdio};

    const GP5: &str = include_str!("../../../crates/xone-consensus/tests/data/gp5-pq1-seal.json");

    /// The bundle names the keystore's address and the key's label, and both signatures verify over the
    /// digests it prints.
    #[test]
    fn register_candidate_signs_the_bundle() {
        use alloy_primitives::{hex, B256};
        let d = Dir::new();
        let pw = d.file("pw", b"test-password\n");
        let (ks, address) = d.keystore(&pw);
        let key = d.file("pq.json", GP5.as_bytes());
        let a = ["register-candidate", "--keystore", &ks, "--password", &pw];
        let b = ["--pq-key", &key, "--chain-id", "551", "--nonce", "3"];
        let v: serde_json::Value =
            serde_json::from_str(&pq(&[&a[..], &b[..]].concat()).unwrap()).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        assert_eq!(s("candidate"), address);
        assert_eq!((&v["chainId"], &v["nonce"]), (&551.into(), &3.into()));
        assert_eq!(v["candSchemeId"], 2);
        assert!(v["candPopLeaf"].is_null() && v["calldata"].is_null());
        let gp5: serde_json::Value = serde_json::from_str(GP5).unwrap();
        let label = gp5["public_key"].as_str().unwrap();
        assert_eq!(
            s("candPk").trim_start_matches("0x"),
            label.trim_start_matches("0x")
        );
        let digest: B256 = s("candEcdsaDigest").parse().unwrap();
        let mut sig = hex::decode(s("candEcdsaR")).unwrap();
        sig.extend(hex::decode(s("candEcdsaS")).unwrap());
        sig.push(u8::try_from(v["candEcdsaV"].as_u64().unwrap()).unwrap() - 27);
        let who = xone_primitives::ecrecover(&digest, &sig).unwrap();
        assert_eq!(format!("{who:#x}"), address);
        assert_eq!(hex::decode(s("candPopSig")).unwrap().len(), 3309);

        let wrong = d.file("wrong", b"wrong\n");
        let e = pq(&[&a[..], &b[..], &["--pq-password", &wrong]].concat()).unwrap_err();
        assert!(e.contains("wrong password"), "{e}");
    }

    #[test]
    fn account_keygen_prints_the_scheme_name() {
        let d = Dir::new();
        let (pw, out) = (d.file("pw", b"test-password\n"), d.path("acct.json"));
        let a = ["account-keygen", "--scheme", "mldsa44", "--out", &out];
        let text = pq(&[&a[..], &["--password", &pw, "--lightkdf"]].concat()).unwrap();
        let want = format!("{out}: ML-DSA-44 (0x0008), public key 1312 bytes, key-keccak256=0x");
        assert!(text.starts_with(&want), "{text}");
    }

    /// The files of `xone pq signer`: the keystore and three role keys under one password, and a 0700
    /// directory for the socket.
    struct Signer {
        d: Dir,
        address: String,
        args: Vec<(&'static str, String)>,
    }

    impl Signer {
        fn new() -> Self {
            let d = Dir::new();
            let pw = d.file("pw", b"test-password\n");
            let (ks, address) = d.keystore(&pw);
            let prefix = d.path("role");
            let a = ["keygen", "--out", &prefix, "--password", &pw, "--lightkdf"];
            pq(&a).unwrap();
            std::fs::create_dir(d.path("run")).unwrap();
            std::fs::set_permissions(d.path("run"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let args = vec![
                ("--keystore", ks),
                ("--password", pw),
                ("--pq.keyfile", format!("{prefix}-seal.json")),
                ("--socket", d.path("run/s")),
                ("--state-dir", d.path("state")),
                ("--chainid", "5051".to_string()),
            ];
            Self { d, address, args }
        }
        fn args(&self, change: &[(&str, &str)]) -> Vec<String> {
            let mut out = vec!["signer".to_string()];
            for (k, v) in &self.args {
                let v = change
                    .iter()
                    .find(|c| c.0 == *k)
                    .map_or(v.as_str(), |c| c.1);
                out.extend([k.to_string(), v.to_string()]);
            }
            out
        }
        fn err(&self, change: &[(&str, &str)], init: bool) -> String {
            let mut a = self.args(change);
            a.extend(init.then(|| "--init-fence".to_string()));
            pq(&a.iter().map(String::as_str).collect::<Vec<_>>()).unwrap_err()
        }
    }

    /// The chain id, the ECDSA keystore, the role keys, the fence, then the socket. Each case leaves
    /// later checks failing too. No fence file is written before the keys are open.
    #[test]
    fn signer_checks_in_order() {
        let s = Signer::new();
        let (none, open) = (s.d.path("none"), s.d.path("open"));
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = format!("{open}/s");
        let bad_sock = ("--socket", sock.as_str());
        let bad_key = ("--pq.keyfile", none.as_str());
        let bad_ks = ("--keystore", none.as_str());
        assert_eq!(
            s.err(&[("--chainid", "x"), bad_ks, bad_key, bad_sock], false),
            "--chainid x: not a number"
        );
        for id in ["1", "50", "51"] {
            assert_eq!(
                s.err(&[("--chainid", id), bad_ks, bad_key, bad_sock], true),
                format!("refused on chain id {id}: this signer holds software keys")
            );
        }
        assert_eq!(
            s.err(&[bad_ks, bad_key, bad_sock], true),
            format!("--keystore {none}: {none}: i/o error: entity not found")
        );
        assert_eq!(
            s.err(&[bad_ks, ("--password", &sock), bad_key, bad_sock], true),
            format!("--keystore {none}: {sock}: i/o error: entity not found")
        );
        assert_eq!(
            s.err(&[bad_key, bad_sock], true),
            format!("--pq.keyfile {none}: not a <prefix>-seal.json file")
        );
        let lost = format!("{none}-seal.json");
        let e = s.err(&[("--pq.keyfile", &lost), bad_sock], true);
        assert!(e.contains(&lost), "{e}");
        assert!(!Path::new(&s.d.path("state")).exists());
        let e = s.err(&[bad_sock], false);
        let fence = s.d.path("state/fence-");
        let want = format!(
            "--state-dir {}: no fence file {fence}{}: if this is the first start",
            s.d.path("state"),
            &s.address[2..]
        );
        assert!(e.starts_with(&want), "{e}");
        let e = s.err(&[bad_sock], true);
        // the socket's owner check reads /proc, so elsewhere the last step stops there
        if cfg!(target_os = "linux") {
            assert_eq!(
                e,
                format!("{open}: socket directory mode 755 lets other users in; use chmod 700")
            );
        } else {
            assert!(e.starts_with("current user: "), "{e}");
        }
        assert!(Path::new(&format!("{fence}{}", &s.address[2..])).exists());
    }

    /// The longest wait for the signer's first line and for each read of an answer.
    #[cfg(target_os = "linux")]
    const WAIT: std::time::Duration = std::time::Duration::from_secs(60);

    #[cfg(target_os = "linux")]
    struct Running(Child);
    #[cfg(target_os = "linux")]
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// With `--init-fence` the first start writes fence 0, prints one line once the socket is bound, and
    /// serves the validator's address and three role keys; the next start needs no flag.
    #[cfg(target_os = "linux")]
    #[test]
    fn signer_serves_the_keys_it_was_given() {
        let s = Signer::new();
        let sock = s.d.path("run/s");
        for init in [true, false] {
            let mut c = Command::new(env!("CARGO_BIN_EXE_xone"));
            c.arg("pq").args(s.args(&[])).stdout(Stdio::piped());
            if init {
                c.arg("--init-fence");
            }
            let mut run = Running(c.spawn().unwrap());
            // a stalled child fails the test instead of holding it
            let out = run.0.stdout.take().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut line = String::new();
                let _ = tx.send(BufReader::new(out).read_line(&mut line).map(|_| line));
            });
            let line = rx.recv_timeout(WAIT).unwrap().unwrap();
            let shown: alloy_primitives::Address = s.address.parse().unwrap();
            assert_eq!(
                line,
                format!("validator {shown}: ECDSA and ML-DSA-65 vote, timeout and seal keys on unix:{sock}\n")
            );
            let get = |path: &str| {
                let mut c = std::os::unix::net::UnixStream::connect(&sock).unwrap();
                c.set_read_timeout(Some(WAIT)).unwrap();
                c.set_write_timeout(Some(WAIT)).unwrap();
                write!(
                    c,
                    "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                let mut r = String::new();
                c.read_to_string(&mut r).unwrap();
                r
            };
            assert!(get("/v1/publicKeys").contains(&shown.to_string()));
            let keys = get("/v1/pqPublicKeys");
            assert_eq!(keys.matches("publicKey").count(), 3, "{keys}");
            for role in ["vote", "timeout", "seal"] {
                let f = std::fs::read(s.d.path(&format!("role-{role}.json"))).unwrap();
                let v: serde_json::Value = serde_json::from_slice(&f).unwrap();
                let label = v["public_key"].as_str().unwrap().trim_start_matches("0x");
                let want = format!(r#""domain":"xone/{role}-v2","publicKey":"0x{label}""#);
                assert!(keys.contains(&want), "{role}");
            }
        }
    }
}
