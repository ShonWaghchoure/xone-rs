# Slashing-protection interchange

`xone account safety-export` and `xone account safety-import` move XDC signer
safety history between hosts as a versioned JSON document (`xdc-1`), in the
style of EIP-3076. The document holds the genesis hash, the signer address, and
the watermarks for proposals, votes, timeouts, V1 seals, and their signing
roots. It never contains private keys or passwords.

The durable record stays at `<datadir>/xone/safety/safety.rec`. Stop the node
before import or export so the safety file lock is free.

## Export

```text
xone account safety-export --datadir <datadir> <file>
```

The command reads the chain marker (`xone-chain.json`) and the safety record,
and writes `<file>` with mode 0600. A missing record, a locked file, or a
`--address` that does not match the record is a typed refusal. Verify the
document is JSON with `"interchange_format_version": "xdc-1"` and the expected
`genesis_hash`.

## Import

```text
xone account safety-import --datadir <datadir> <file>
```

The command refuses:

- a malformed document or a format version other than `xdc-1`
- a `genesis_hash` that does not match this datadir's chain marker
- an entry whose watermarks are behind the local record (`lower history`)
- duplicate identities in one document, or conflicting signing roots at the
  same round

A successful import never lowers an existing watermark. Equal history is a
no-op. A document that is ahead raises only the higher fields and advances the
record sequence. Pass `--address` when the document lists more than one signer.

Unsupported: there is no live RPC for interchange, and eth2 EIP-3076 documents
(`interchange_format_version: "5"`) are not accepted. This profile is XDC-only.

## After a rewind below the committed block

`xone db unwind --below-committed` keeps the safety record byte for byte. The record covers rounds
above the new head, so the validator:

- refuses to vote, time out or propose in a round it may already have signed;
- votes only for a block whose QC is above its lock round, or that extends the locked block.

The validator joins again when it follows a chain that still has the removed blocks past those rounds.
If you have the removed blocks in a file, import it while the node is stopped, then start the node. A
running validator that gets back, as its new head, a block it sealed itself stays in its old round
until a peer sends a newer QC or TC, or until it restarts.

**A halted network goes on from `N` only if a quorum of the committee of block `N + 1` has signed
nothing past the round of `N`: no vote, no timeout, no lock.** Then those validators can certify another
block on `N`, and the rewound validator follows them without signing until the chain passes its rounds
and its lock. Otherwise the network stays halted: the validators that signed above `N` cannot vote or
time out in the old rounds, and their lock refuses a different block. It can then continue only when the
removed blocks come back, from a node that kept them or from a file made with `xone export` before the
rewind. If the same committee certified block `N + 1` before, no such quorum exists, because two quorums
of one committee share validators.

Before you rewind a halted network, check:

1. the committee of block `N + 1` and the number of signatures its quorum needs;
2. which of those validators signed above `N`: the voted, timeout and lock rounds that
   `xone account safety-export` shows for each, compared with the round of `N`.

A network that goes on from `N` replaces blocks that were already committed, perhaps by a smaller
committee. Anyone who relied on them as final sees them reversed.

Do not delete the record to get past this. Without it the validator can sign a second, different
message for the same round, which is slashable.

## Check

After import, export again and confirm the watermarks are at least those of the
source document and the genesis hash is unchanged.
