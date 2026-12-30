use super::*;
use crate::services::pq_epoch_prover::{EpochProverConfig, EpochProverDaemon};
use xone_consensus::v2::pq_keys_root::{pq_keys_root, ActiveKeyLeaf};
use xone_consensus::v2::pq_registry_a1::{
    candidate_genesis_writes, mapping_u64_slot, PQ_REGISTRY_A1_ADDRESS, SLOT_PQ_KEYS_ROOT,
};
use xone_net::pq_epoch_proof::{CIRCUIT_VERSION_V05, CIRCUIT_VERSION_V06};
use xone_net::pq_sidecar::BlockEpochProof;

const EPOCH: u64 = 4;
const VALIDATORS: usize = 2;
const PROVER: usize = 2;
const BLOCK_TIME: Duration = Duration::from_secs(2);

fn attestation_key(i: usize) -> PqKey {
    PqKey::from_seed(&[0x51 + u8::try_from(i).unwrap(); 32])
}

fn net() -> Net {
    let mut net = Net::new(VALIDATORS, EPOCH, [Next::Same; N]);
    let mut storage = std::collections::BTreeMap::new();
    let mut leaves = Vec::new();
    for i in 0..VALIDATORS {
        let key = attestation_key(i);
        let writes = candidate_genesis_writes(net.who(i), key.id(), 0, &key.public_key());
        storage.extend(writes.into_iter().map(|(slot, v)| (slot, B256::from(v))));
        leaves.push(ActiveKeyLeaf {
            candidate: net.who(i),
            scheme_id: key.id(),
            active_pk: key.public_key().to_vec(),
        });
    }
    leaves.sort_by_key(|l| l.candidate);
    let root = pq_keys_root(&leaves).unwrap();
    storage.extend((0..8).map(|e| (mapping_u64_slot(e, SLOT_PQ_KEYS_ROOT), root)));
    net.genesis.alloc.insert(
        PQ_REGISTRY_A1_ADDRESS,
        xone_chainspec::GenesisAccount {
            nonce: 1,
            code: Bytes::from_static(&[0]),
            storage: storage.into_iter().collect(),
            ..Default::default()
        },
    );
    net
}

struct Node {
    core: Arc<Core>,
    peers: Peers,
    _stop: watch::Sender<bool>,
}

fn start(net: &Net, i: usize) -> Node {
    let core = net.core(&[]);
    let mut node = v06_test_follower(core.clone());
    let mut cfg = xone_net::peers::Config::new("t", core.spec.chain_id, core.genesis);
    cfg.versions = xone_net::eth::with_pq_wire(cfg.versions);
    cfg.pq_v06_sidecar_from = Some(1);
    let secret = [0x31 + u8::try_from(i).unwrap(); 32];
    let secret = secp256k1::SecretKey::from_secret_bytes(secret).unwrap();
    let (peers, mut events) = Peers::new(cfg, secret);
    node.peers = peers.clone();
    let mut pq = node.pq.take().unwrap();
    pq.set_v06_block(1);
    if i == PROVER {
        let cfg = EpochProverConfig {
            enabled: true,
            ..Default::default()
        };
        let prover = Arc::new(EpochProverDaemon::start(&cfg, false, None).unwrap());
        node.epoch_prover = Some(prover.clone());
        pq = pq.with_epoch_prover(Some(prover));
    } else {
        let signer = EpochAttestationSigner::new(net.who(i), vec![attestation_key(i)]);
        node.epoch_attestation_signer = Some(Arc::new(signer));
    }
    node.pq = Some(pq);
    let mut server = Server {
        core: core.clone(),
        peers: peers.clone(),
        pool: node.pool.clone(),
        serving: Arc::new(Semaphore::new(SERVING)),
        jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
        budget: None,
        serve_cells: false,
    };
    let (fwd, rest) = mpsc::channel(1024);
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            match ev {
                Event::Message { peer, msg, .. } if for_server(&msg) => server.serve(&peer, &msg),
                ev => {
                    if fwd.send(ev).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(node.run(rest, stopped));
    Node {
        core,
        peers,
        _stop: stop,
    }
}

async fn connect(a: &Node, b: &Node) {
    let (x, y) = tokio::io::duplex(1 << 20);
    let (x, y) = tokio::join!(
        a.peers.attach(x, Some(b.peers.id())),
        b.peers.attach(y, None)
    );
    assert_eq!((x.unwrap(), y.unwrap()), (b.peers.id(), a.peers.id()));
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let wait = timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    assert!(wait.await.is_ok(), "{what}");
}

async fn seal(net: &Net, nodes: &[Node]) {
    let parent = nodes[0].core.hist.read().tip().header.clone();
    let number = parent.number + 1;
    let draft = net.next(&nodes[0].core, number, &Tweak::default());
    let sealer = &nodes[net.id(draft.0.coinbase)];
    let proof = sealer.core.v06.select_oldest_unproven_proof(number / EPOCH);
    let item = proof.as_ref().map(BlockEpochProof::encode_body_item);
    let tweak = Tweak {
        proof,
        ..Default::default()
    };
    let (h, sidecar) = net.next(&sealer.core, number, &tweak);
    let sealed = Body {
        epoch_proof: item.clone(),
        ..body()
    };
    sealer.core.v06.push_local_sidecar(number / EPOCH, sidecar);
    sealer.core.import(h.clone(), sealed, now()).unwrap();
    let td = sealer.core.hist.read().td;
    sealer.peers.set_head(h.hash(), td);
    let block = xone_net::eth::Block {
        header: h.clone(),
        transactions: Vec::new(),
        uncles: Vec::new(),
        withdrawals: None,
        epoch_proof: item.map(Raw),
    };
    let msg = Message::NewBlock(Box::new(xone_net::eth::NewBlock { block, td }));
    for p in sealer.peers.peer_ids() {
        sealer.peers.send(&p, msg.clone()).unwrap();
    }
    wait_for(&format!("block {number} reaches every node"), || {
        nodes.iter().all(|n| n.core.head() == (number, h.hash()))
    })
    .await;
    let info = xone_primitives::BlockInfo {
        hash: h.hash(),
        round: number,
        number,
    };
    let gap = net.gap(net.epoch_of(&sealer.core).switch);
    let payload = xone_consensus::v2::cert::vote_payload(&info, gap);
    for (i, node) in nodes.iter().enumerate().take(VALIDATORS) {
        let key = net.pq(i, number / EPOCH);
        let domain = xone_primitives::Domain::VoteV2;
        let (ec, pq) = v06_hybrid_sig(&net.spec, &net.keys[i].0, key, domain, &payload);
        node.peers
            .broadcast_bft(&BftMessage::Vote(xone_primitives::Vote {
                proposed_block_info: info.clone(),
                signature: Bytes::from([ec.as_ref(), pq.as_ref()].concat()),
                gap_number: gap,
            }));
    }
}

fn proof_version(node: &Node, epoch: u64) -> Option<u16> {
    let proofs = node.core.pq_epoch_proofs.read().unwrap();
    proofs.get(&epoch).map(|p| p.circuit_version)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_node_prover_delivers_epoch_proofs_that_a_validator_commits() {
    let net = net();
    let mut nodes: Vec<Node> = (0..VALIDATORS).map(|i| start(&net, i)).collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    nodes.push(start(&net, PROVER));
    connect(&nodes[0], &nodes[1]).await;
    connect(&nodes[PROVER], &nodes[0]).await;
    connect(&nodes[PROVER], &nodes[1]).await;
    let mut clock = interval(BLOCK_TIME);
    clock.tick().await;
    while nodes[0].core.head().0 < 3 * EPOCH {
        clock.tick().await;
        seal(&net, &nodes).await;
    }
    for (epoch, version) in [(0, CIRCUIT_VERSION_V05), (1, CIRCUIT_VERSION_V06)] {
        assert_eq!(proof_version(&nodes[PROVER], epoch), Some(version));
        assert!(
            (nodes[..VALIDATORS].iter()).any(|n| proof_version(n, epoch) == Some(version)),
            "no validator received the proof of epoch {epoch}"
        );
        let commits: Vec<_> = (nodes.iter())
            .map(|n| n.core.v06.committed_proof(epoch))
            .collect();
        assert!(commits[0].is_some(), "no block commits the proof");
        assert!(commits.iter().all(|c| *c == commits[0]), "{commits:?}");
    }
}
