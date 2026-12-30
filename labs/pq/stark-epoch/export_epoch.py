#!/usr/bin/env python3
"""Export one leanSig epoch of a WP v0.6 chain for the STARK epoch-proof lab (read-only).

For every block of epoch E (blocks E*L .. E*L+L-1) it writes the seal signature and the QC signatures
that the block's sidecar carries, the 32-byte digest each one signs, its signer and its leanSig key.
Nothing here verifies a signature: `cargo run --release --features pq-devnet -- verify <out.json>` does.

Inputs: a JSON-RPC URL of a node of the chain (eth_getBlockByNumber, XDPoS_getV2BlockByNumber,
eth_getPqV05Account) and a directory of the node's settled sidecar files (`<epoch>-<blockhash>.sidecar`),
read as files because the eth_getPqSidecar call is newer than the nodes it was tested on.

Usage: export_epoch.py RPC_URL SIDECAR_DIR EPOCH EPOCH_LENGTH SEAL_PROOF_BLOCK OUT.json
(SEAL_PROOF_BLOCK: the chain's pqV06SealProofBlock, or -1 if it has none.)
"""
import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

import rlp
from Crypto.Hash import keccak


def k256(b: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=b).digest()


def call(url, method, *params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(),
                                 {"content-type": "application/json", "user-agent": "pq-lab-export/1"})
    for wait in (0.5, 1, 2, 4, 8, 0):
        try:
            r = json.load(urllib.request.urlopen(req, timeout=30))
            break
        except urllib.error.HTTPError as e:  # a node rate-limits its HTTP port: back off
            if e.code != 429 or not wait:
                raise
            time.sleep(wait)
    if "error" in r:
        raise SystemExit(f"{method}: {r['error']}")
    return r["result"]


def hb(x: str) -> bytes:
    x = x[2:] if x.startswith("0x") else x
    return bytes.fromhex(x)


def qint(x: str) -> int:
    return int(x, 16)


def seal_digest(b, qc_sigs, seal_proof: bool) -> bytes:
    """`v06_proposer_seal_digest`: `v2_sig_hash` of the header with its extra rebuilt as Extra v2 (the sidecar's QC
    signatures put back), then `keccak256(digest || epochProofHash)` from the seal-proof row on (`seal_proof`)."""
    rnd, (ph, pr, pn, gap), _ = extra_v3(hb(b["extraData"]))
    extra2 = b"\x02" + rlp.encode([rnd, [[ph, pr, pn], list(qc_sigs), gap]])
    fields = [hb(b["parentHash"]), hb(b["sha3Uncles"]), hb(b["miner"]), hb(b["stateRoot"]), hb(b["transactionsRoot"]),
              hb(b["receiptsRoot"]), hb(b["logsBloom"]), qint(b["difficulty"]), qint(b["number"]), qint(b["gasLimit"]),
              qint(b["gasUsed"]), qint(b["timestamp"]), extra2, hb(b["mixHash"]), hb(b["nonce"]),
              hb(b.get("validators") or "0x"), hb(b.get("penalties") or "0x")]
    if b.get("baseFeePerGas"):
        fields.append(qint(b["baseFeePerGas"]))
    digest = k256(rlp.encode(fields))
    return k256(digest + hb(b["epochProofHash"])) if seal_proof and b.get("epochProofHash") else digest


def extra_v3(extra: bytes):
    """`3 || rlp([round, [[hash, round, number], gap, bitmap14, sigsRoot]])`."""
    if not extra or extra[0] != 3:
        raise SystemExit("not an Extra v3 header")
    rnd, qc = rlp.decode(extra[1:])
    (h, r, n), gap, bitmap, _ = qc
    return rlp.sedes.big_endian_int.deserialize(rnd), (h, *(rlp.sedes.big_endian_int.deserialize(v) for v in (r, n, gap))), bitmap


def sidecar(dirp: pathlib.Path, block_hash: str):
    files = list(dirp.glob(f"*-{block_hash[2:]}.sidecar"))
    if len(files) != 1:
        raise SystemExit(f"{len(files)} sidecar files for {block_hash}")
    raw = files[0].read_bytes()
    at = raw.index(b"XONESC06") + 8
    item = rlp.codec.consume_item(raw, at)[0]
    bh, qc_sigs, seal_sig = item[:3]
    if "0x" + bh.hex() != block_hash:
        raise SystemExit(f"sidecar names {bh.hex()}, not {block_hash}")
    return qc_sigs, seal_sig


def main(url, sc_dir, epoch, length, seal_proof_block, out):
    sc_dir, epoch, length = pathlib.Path(sc_dir), int(epoch), int(length)
    keys, blocks = {}, []
    for n in range(epoch * length, epoch * length + length):
        seal_proof = 0 <= int(seal_proof_block) <= n
        b = call(url, "eth_getBlockByNumber", hex(n), False)
        mns = call(url, "XDPoS_getV2BlockByNumber", hex(n))["masternodes"]
        rnd, (ph, pr, pn, gap), bitmap = extra_v3(hb(b["extraData"]))
        qc_sigs, seal_sig = sidecar(sc_dir, b["hash"])
        slots = [i for i in range(108) if bitmap[i // 8] >> (i % 8) & 1]
        if len(slots) != len(qc_sigs):
            raise SystemExit(f"block {n}: {len(slots)} bitmap bits, {len(qc_sigs)} QC signatures")
        # A QC in block n certifies its parent: rlp([[hash, round, number], gap]) (geth VoteForSign).
        vote = k256(rlp.encode([[ph, pr, pn], gap]))
        sigs = [{"type": 0, "round": rnd, "digest": seal_digest(b, qc_sigs, seal_proof).hex(), "signer": b["miner"], "sig": seal_sig.hex()}]
        for slot, s in zip(slots, qc_sigs):
            sigs.append({"type": 1, "round": pr, "digest": vote.hex(), "signer": mns[slot], "sig": s.hex()})
        for s in sigs:
            if s["signer"] not in keys:
                acct = call(url, "eth_getPqV05Account", s["signer"])["candidate"]["effective"]
                if acct["schemeId"] != "0x17":
                    raise SystemExit(f"{s['signer']}: scheme {acct['schemeId']}, not leanSig")
                keys[s["signer"]] = acct["publicKey"][2:]
        blocks.append({"number": n, "hash": b["hash"][2:], "bitmap": bitmap.hex(), "sigs": sigs})
        print(f"block {n}: seal + {len(qc_sigs)} QC signatures", file=sys.stderr)
    chain_id = qint(call(url, "eth_chainId"))
    json.dump({"chainId": chain_id, "epoch": epoch, "epochLength": length, "keys": keys, "blocks": blocks}, open(out, "w"))


if __name__ == "__main__":
    if len(sys.argv) != 7:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
