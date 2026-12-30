#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
//! The receipts-root and body-versus-header checks run on every imported block and no switch can turn
//! them off. This is a source check (a grep), next to the behavioural tests in `chain.rs`
//! (`every_check_runs_on_every_import`, `header_check_runs_before_anything_is_stored`).

const INSERT: &str = include_str!("../src/chain/insert.rs");
const SOURCES: [(&str, &str); 23] = [
    ("lib.rs", include_str!("../src/lib.rs")),
    ("executor.rs", include_str!("../src/executor.rs")),
    ("store.rs", include_str!("../src/store.rs")),
    ("chain/mod.rs", include_str!("../src/chain/mod.rs")),
    ("chain/insert.rs", INSERT),
    (
        "chain/fork_choice.rs",
        include_str!("../src/chain/fork_choice.rs"),
    ),
    ("chain/reorg.rs", include_str!("../src/chain/reorg.rs")),
    ("chain/resume.rs", include_str!("../src/chain/resume.rs")),
    (
        "chain/set_head.rs",
        include_str!("../src/chain/set_head.rs"),
    ),
    (
        "chain/side_index.rs",
        include_str!("../src/chain/side_index.rs"),
    ),
    ("testkit/mod.rs", include_str!("../src/testkit/mod.rs")),
    ("testkit/mem.rs", include_str!("../src/testkit/mem.rs")),
    ("testkit/exec.rs", include_str!("../src/testkit/exec.rs")),
    ("xdc.rs", include_str!("../src/xdc.rs")),
    ("import.rs", include_str!("../src/import.rs")),
    ("export.rs", include_str!("../src/export.rs")),
    ("stages/mod.rs", include_str!("../src/stages/mod.rs")),
    (
        "stages/headers.rs",
        include_str!("../src/stages/headers.rs"),
    ),
    ("stages/bodies.rs", include_str!("../src/stages/bodies.rs")),
    (
        "stages/senders.rs",
        include_str!("../src/stages/senders.rs"),
    ),
    (
        "stages/execute.rs",
        include_str!("../src/stages/execute.rs"),
    ),
    ("stages/finish.rs", include_str!("../src/stages/finish.rs")),
    ("Cargo.toml", include_str!("../Cargo.toml")),
];

#[test]
fn body_and_receipt_verification_is_unconditional_in_the_import_path() {
    let body = INSERT.split("fn execute_locked(").nth(1).unwrap();
    let pre = "verifier.verify_body_with(&block.header, &block.body, tx_root_derived)?;";
    let post = "check_receipts(&verifier, &block.header, block.body.transactions.len(), &ex)?;";
    let (pre_at, post_at) = (
        body.find(pre).expect("body check"),
        body.find(post).expect("receipt check"),
    );
    // The body is checked against the header before anything is executed.
    assert!(pre_at < body.find("self.exec.execute(").unwrap());
    // From the known-record exit to the body check: no branch can skip it.
    let before = &body[..pre_at];
    let from = before
        .rfind("let known = ")
        .expect("the known-record path ends before the check");
    let tail = &before[from..];
    let tail = &tail[tail.find("return self.settle(rec, true)").unwrap()..];
    let tail: String = tail
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    for word in ["if ", "match ", "else", "cfg", "while", "for "] {
        assert!(
            !tail.contains(word),
            "`{word}` between the known-record exit and the body check"
        );
    }
    // From the execution result to the receipt check: a straight line, no branch, no early return.
    let from = body[..post_at]
        .rfind("let ex = executed?;")
        .expect("verification follows execution");
    let between = body[from..post_at].replace("executed?;", "");
    for word in [
        "if ", "match ", "return", "?.", "else", "cfg", "while", "for ",
    ] {
        assert!(
            !between.contains(word),
            "`{word}` between execution and the receipt check"
        );
    }
    // The block is committed or stored only after the receipt check and the three comparisons.
    let tail = &body[post_at..];
    let gas = tail.find("ex.gas_used != block.header.gas_used").unwrap();
    let bal = tail
        .find("ex.access_list_hash != block.header.block_access_list_hash")
        .unwrap();
    let roots = tail
        .find("ex.state_root != block.header.state_root")
        .unwrap();
    // `execute_locked` hands the checked record back as `Executed::Rec`; its callers settle it
    let settle = tail.find("Executed::Rec(").unwrap();
    assert!(gas < bal && bal < roots && roots < settle);
    // `settle` is reached from `insert_locked_with` and `commit_prepared` only through the record
    // `execute_locked` returns after those checks, or its known-record path, and from `adopt_hash` (Engine API forkchoice) only for a record already stored, which
    // got there through this verified path.
    // the fifth is `adopt_hash` committing a held payload: `hold` is fed only by the keep-head
    // arm of `insert_locked_with`, with the record `execute_locked` returned after the checks.
    assert_eq!(INSERT.matches("self.settle(").count(), 5);
    assert_eq!(INSERT.matches("self.hold(").count(), 1);
    assert!(INSERT.contains("self.hold(*rec)?;"));
    assert_eq!(INSERT.matches("Executed::Rec(").count(), 3); // built once (in execute_locked, after the checks), matched by the two callers
    let adopt = INSERT.split("fn adopt_hash").nth(1).unwrap();
    let adopt = &adopt[..adopt.find("\n    }\n").unwrap()];
    assert!(adopt.contains("record_any(") && adopt.contains("self.settle(rec, true)"));
    assert!(adopt.contains("self.take_held(hash)") && adopt.contains("self.settle(rec, false)"));
    // The header check runs in `insert`, before the lock, with no condition.
    let insert = INSERT
        .split("pub fn insert")
        .nth(1)
        .unwrap()
        .split("fn insert_locked")
        .next()
        .unwrap();
    let call = insert.find("self.check_header(&block, &parent, now)?;");
    assert!(call.unwrap() < insert.find("lock_import").unwrap());
    let body_of = |name: &str| {
        let f = INSERT.split(name).nth(1).unwrap();
        f[..f.find("\n    }\n").unwrap()].to_owned()
    };
    let check = body_of("fn check_header(");
    assert!(check.contains(".check(&self.reader(), &block.header, parent, now);"));
    assert!(check.contains("self.read_since(before, checked.map_err(InsertError::from))"));
    for word in ["if ", "match ", "return", "?", "cfg"] {
        assert!(!check.contains(word), "`{word}` in the header check");
    }
    let kept = body_of("fn read_since<T>(");
    assert!(kept.contains("r.map_err(|e| match e {") && !kept.contains("Ok("));
}

#[test]
fn nothing_in_the_crate_can_switch_a_check_off() {
    let banned = [
        "env::var",
        "cfg(feature",
        "cfg(not",
        "cfg!(",
        "skip_verify",
        "skip_body",
        "no_verify",
        "unchecked",
        "disable_",
        "bypass",
        "trusted",
        "lenient",
        "insecure",
    ];
    for (file, text) in SOURCES {
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for w in banned {
            assert!(!code.contains(w), "{file}: `{w}`");
        }
    }
    // `testkit` is empty: it adds the in-memory store, the test executor and the XDC executor, and no
    // check is behind it. `pq-devnet` adds the post-quantum anchor checks; a build without it refuses
    // such an anchor (below). Any other feature, or a different body, could switch a check and fails here.
    let manifest = SOURCES[SOURCES.len() - 1].1;
    assert_eq!(manifest.matches("[features]").count(), 1);
    let features: Vec<&str> = manifest
        .split("[features]")
        .nth(1)
        .unwrap()
        .lines()
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        features,
        [
            "testkit = []",
            r#"pq-devnet = ["xone-consensus/pq-devnet", "xone-primitives/pq-devnet"]"#
        ],
        "a Cargo feature could switch a check"
    );
    // ...and the feature gates only the two modules named for it, in `lib.rs`.
    let gates: Vec<(&str, usize)> = SOURCES
        .iter()
        .filter(|(f, _)| *f != "Cargo.toml")
        .map(|(f, t)| {
            let code = t.lines().filter(|l| !l.trim_start().starts_with("//"));
            (*f, code.filter(|l| l.contains("feature =")).count())
        })
        .filter(|(_, n)| *n > 0)
        .collect();
    assert_eq!(
        gates,
        [("lib.rs", 2)],
        "`feature =` outside the two testkit modules"
    );
    let pq = "feature = \"pq-devnet\"";
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut gated = vec![];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if std::fs::read_to_string(&p).unwrap().contains(pq) {
                gated.push(p);
            }
        }
    }
    assert_eq!(gated.len(), 1, "{gated:?}");
    assert!(gated[0].ends_with("bootstrap/anchor.rs"));
    let anchor = include_str!("../src/bootstrap/anchor.rs");
    let off: Vec<&str> = anchor
        .split("#[cfg(not(feature = \"pq-devnet\"))]")
        .collect();
    assert_eq!((anchor.matches(pq).count(), off.len()), (4, 3));
    for arm in &off[1..] {
        let arm = &arm[..arm.find("\n    }\n").unwrap()];
        assert!(arm.contains("Err(AnchorError::PqDevnetOff)"), "{arm}");
    }
    let lib = SOURCES[0].1;
    for module in ["testkit", "xdc"] {
        let gated = format!("#[cfg(any(test, feature = \"testkit\"))]\npub mod {module};");
        assert!(lib.contains(&gated), "`{module}` must be the gated module");
    }
}
