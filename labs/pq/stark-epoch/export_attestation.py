#!/usr/bin/env python3
"""Export one epoch's v0.6 epoch attestations (the interim quorum attestation's signatures) for the v1 STARK lab.

Reads the committed interim quorum attestation of EPOCH over JSON-RPC (`eth_getPqEpochProof`) and the epoch's headers,
recomputes the signed digest `keccak256("XDC-PQ-V06-EPOCH-ATTEST-V1" || base || public_inputs_hash)` from the headers
(it checks the headers root against the proof), and writes the attestations in the export_epoch.py format with
type 3. The digest is signed as is, at the attestation leaf. Read-only.

Usage: export_attestation.py RPC_URL EPOCH EPOCH_LENGTH OUT.json
"""
import json
import sys

from export_epoch import call, extra_v3, hb, k256, qint

DEPTH = 7  # PQ_KEYS_ROOT_DEPTH


def be(n, w):
    return n.to_bytes(w, "big")


def main(url, epoch, length, out):
    epoch, length = int(epoch), int(length)
    p = call(url, "eth_getPqEpochProof", hex(epoch))
    if not p or qint(p["circuitVersion"]) != 2:
        raise SystemExit("no v0.6 interim quorum attestation for that epoch")
    raw = hb(p["proof"])
    if raw[:8] != b"XONE-EPB":
        raise SystemExit("not an interim quorum attestation")
    e, qcc, thr, n = int.from_bytes(raw[9:17], "big"), int.from_bytes(raw[17:21], "big"), int.from_bytes(raw[21:23], "big"), int.from_bytes(raw[23:25], "big")
    last, hroot, kroot, prev, scom = (raw[25 + 32 * i:57 + 32 * i] for i in range(5))
    if e != epoch or qcc != length:
        raise SystemExit("proof header does not match the epoch")
    blocks = [call(url, "eth_getBlockByNumber", hex(epoch * length + i), False) for i in range(length)]
    hashes = [hb(b["hash"]) for b in blocks]
    if k256(b"XDC-PQ-V05-HEADERS-ROOT-V1" + be(length, 8) + b"".join(hashes)) != hroot or hashes[-1] != last:
        raise SystemExit("the headers do not give the proof's headers root")
    bitmaps = [extra_v3(hb(b["extraData"]))[2] for b in blocks]
    broot = k256(b"XDC-PQ-V06-SIGNER-BITMAPS-ROOT-V1" + be(length, 4) + b"".join(bitmaps))
    pih = k256(b"XDC-PQ-V06-EPOCH-PUBLIC-INPUTS-V1" + be(epoch, 8) + last + hroot + kroot + b"\x00\x00" + broot + be(length, 4))
    base = k256(b"XDC-PQ-V05-EPOCH-ATTEST-V1" + be(epoch, 8) + last + hroot + kroot + prev + scom + be(qcc, 4))
    digest = k256(b"XDC-PQ-V06-EPOCH-ATTEST-V1" + base + pih)
    rnd = extra_v3(hb(blocks[-1]["extraData"]))[0]
    at, keys, sigs = 8 + 1 + 8 + 4 + 2 + 2 + 5 * 32 + 16 + 32, {}, []  # 16-byte key-slot bitmap, transcript
    for _ in range(n):
        cand = "0x" + raw[at:at + 20].hex()
        at += 20 + 2 + 1 + DEPTH * 32
        pl = int.from_bytes(raw[at:at + 2], "big"); pk = raw[at + 2:at + 2 + pl]; at += 2 + pl
        sl = int.from_bytes(raw[at:at + 2], "big"); sig = raw[at + 2:at + 2 + sl]; at += 2 + sl
        keys[cand] = pk.hex()
        sigs.append({"type": 3, "round": rnd, "digest": digest.hex(), "signer": cand, "sig": sig.hex()})
    if at != len(raw):
        raise SystemExit("trailing bytes in the proof")
    # A roster key that did not attest: the vectors use it as a non-signer.
    mns = call(url, "XDPoS_getV2BlockByNumber", hex(epoch * length + length - 1))["masternodes"]
    spare = next((m for m in mns if m not in keys), None)
    extra = spare and call(url, "eth_getPqV05Account", spare)["candidate"]["effective"]["publicKey"][2:]
    json.dump({"chainId": qint(call(url, "eth_chainId")), "epoch": epoch, "epochLength": length, "threshold": thr,
               "extraKey": extra, "keys": keys, "blocks": [{"number": epoch * length + length - 1, "hash": last.hex(), "sigs": sigs}]},
              open(out, "w"))
    print(f"epoch {epoch}: {n} attestations (threshold {thr}), last block {last.hex()}", file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
