#![allow(clippy::unwrap_used)]

use super::*;
use crate::services::side_prune::tests::{extend, head, Net};
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(30);

fn start() -> (Net, Arc<Core>, Header) {
    let net = Net::new(2);
    let core = Arc::new(net.open());
    for round in 1..=3 {
        extend(&net, &core, round);
    }
    let parent = head(&core);
    (net, core, parent)
}

fn at(header: &Header) -> u64 {
    now().max(header.timestamp)
}

fn importing(core: &Arc<Core>, header: &Header) -> JoinHandle<Result<Outcome, CoreError>> {
    let (core, header) = (core.clone(), header.clone());
    let at = at(&header);
    spawn(move || core.import(header, Body::default(), at))
}

fn hold(hash: B256) -> (Receiver<()>, SyncSender<()>) {
    let (reached, wait) = sync_channel(1);
    let (release, released) = sync_channel(1);
    history_fault::HOLD
        .lock()
        .unwrap()
        .push((hash, reached, released));
    (wait, release)
}

fn assert_head(core: &Core, header: &Header) {
    assert_eq!(core.chain.head(), (header.number, header.hash()));
    assert_eq!(head(core).hash(), header.hash());
}

#[test]
fn a_peers_sibling_does_not_lose_our_block() {
    let (net, core, parent) = start();
    let ours = net.child(&core, &parent, 41, 0);
    let mut junk = parent.clone();
    junk.timestamp += 1_000_000;
    assert!(core.hist.read().is_head_sibling(&junk));
    let (own, peer) = core.chain.with_store(|_| {
        let own = importing(&core, &ours);
        let mut waited = Duration::ZERO;
        while core.hist.pending().is_none() {
            assert!(waited < LIMIT, "our block never executed");
            sleep(Duration::from_millis(1));
            waited += Duration::from_millis(1);
        }
        let peer = importing(&core, &junk);
        sleep(Duration::from_millis(500));
        (own, peer)
    });
    let own = own.join().unwrap();
    assert!(matches!(own, Ok(Outcome::Extended)), "{own:?}");
    assert!(peer.join().unwrap().is_err());
    assert_head(&core, &ours);
}

#[test]
fn an_unwind_waits_until_the_history_has_the_block() {
    let (net, core, parent) = start();
    let ours = net.child(&core, &parent, 51, 0);
    let (reached, release) = hold(ours.hash());
    let own = importing(&core, &ours);
    reached.recv_timeout(LIMIT).unwrap();
    let unwind = {
        let (core, to) = (core.clone(), parent.number);
        spawn(move || core.unwind_to(to).map(|dropped| dropped.len()))
    };
    sleep(Duration::from_millis(500));
    release.send(()).unwrap();
    assert!(matches!(own.join().unwrap(), Ok(Outcome::Extended)));
    assert_eq!(unwind.join().unwrap().unwrap(), 1);
    assert_head(&core, &parent);
}

#[test]
fn a_run_takes_off_a_block_whose_execution_record_cannot_be_read() {
    let (net, core, parent) = start();
    let first = net.child(&core, &parent, 61, 0);
    let second = net.child(&core, &first, 62, 0);
    let run = |blocks: &[&Header]| {
        let blocks = blocks.iter().map(|h| ((*h).clone(), Body::default()));
        core.import_run(blocks.collect(), at(&second))
    };
    history_fault::RECORD.lock().unwrap().push(second.hash());
    let failed = run(&[&first, &second]);
    history_fault::RECORD
        .lock()
        .unwrap()
        .retain(|h| *h != second.hash());
    assert!(failed.is_err());
    assert_head(&core, &first);
    assert_eq!(run(&[&second]).unwrap(), 1);
    assert_head(&core, &second);
}

#[test]
fn a_failed_block_comes_off_alone_while_another_import_waits() {
    let (net, core, parent) = start();
    let ours = net.child(&core, &parent, 71, 0);
    let theirs = net.child(&core, &parent, 72, 1);
    history_fault::AT.lock().unwrap().push(ours.hash());
    let (reached, release) = hold(ours.hash());
    let own = importing(&core, &ours);
    reached.recv_timeout(LIMIT).unwrap();
    let peer = importing(&core, &theirs);
    sleep(Duration::from_millis(500));
    release.send(()).unwrap();
    let (own, peer) = (own.join().unwrap(), peer.join().unwrap());
    history_fault::AT
        .lock()
        .unwrap()
        .retain(|h| *h != ours.hash());
    assert!(own.is_err());
    assert!(matches!(peer, Ok(Outcome::Extended)), "{peer:?}");
    assert_head(&core, &theirs);
}

#[test]
fn imports_and_unwinds_in_parallel_finish_with_one_head() {
    let (net, core, _) = start();
    for i in 0..40u64 {
        let parent = head(&core);
        let ours = net.child(&core, &parent, 100 + 2 * i, 0);
        let theirs = net.child(&core, &parent, 101 + 2 * i, 1);
        let (done, finished) = channel();
        for header in [ours, theirs] {
            let (core, done) = (core.clone(), done.clone());
            spawn(move || {
                let at = at(&header);
                let _ = core.import(header, Body::default(), at);
                done.send(())
            });
        }
        let (other, to) = (core.clone(), parent.number);
        spawn(move || {
            let _ = other.unwind_to(to);
            done.send(())
        });
        for _ in 0..3 {
            finished.recv_timeout(LIMIT).expect("deadlock");
        }
        assert_head(&core, &head(&core));
    }
}
