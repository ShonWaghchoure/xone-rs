#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Mixed-version wire compatibility: the capabilities this build offers beside eth still name
//! snap/1 and xpre/1, so a peer of the previous release that offers only snap/1 negotiates snap/1,
//! and a peer without xpre/1 never sees xpre codes.

use xone_net::rlpx::{shared_subs, Cap, Sub};

#[test]
fn snap1_stays_offered_beside_the_newer_capabilities() {
    let offered: Vec<(String, u64)> = Sub::ALL
        .iter()
        .flat_map(|s| s.offer())
        .map(|c| {
            (
                String::from_utf8_lossy(c.name.as_ref()).into_owned(),
                c.version,
            )
        })
        .collect();
    assert!(offered.contains(&("snap".to_owned(), 1)), "{offered:?}");
    assert!(offered.contains(&("xpre".to_owned(), 1)), "{offered:?}");
    let snap = Sub::Snap.cap();
    assert_eq!((snap.name.as_str(), snap.version), ("snap", 1));
}

#[test]
fn a_previous_release_peer_with_only_snap1_negotiates_snap1_at_the_same_codes() {
    let ours: Vec<Cap> = std::iter::once(Cap::eth(101))
        .chain(Sub::ALL.iter().flat_map(|s| s.offer()))
        .collect();
    // the previous release: eth and snap/1, no xpre/1
    let previous = [Cap::eth(101), Cap::eth(100), Sub::Snap.cap()];
    let shared = shared_subs(&ours, &previous);
    assert_eq!(shared.len(), 1, "{shared:?}");
    assert_eq!(shared[0].0, Sub::Snap);
    // the same first code as two previous-release peers agree on, so neither side shifts codes
    assert_eq!(shared[0].1, shared_subs(&previous, &previous)[0].1);
    // two nodes of this build share xpre/3 after snap
    let both = shared_subs(&ours, &ours);
    assert_eq!(
        both.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
        vec![Sub::Snap, Sub::Xpre3]
    );
    assert_eq!(both[0].1, shared[0].1);
}
