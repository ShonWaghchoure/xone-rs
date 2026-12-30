# xone network init

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write genesis.json, forks.json and per-node config.toml, node key, static nodes and masternode key for a local private network.

Usage: xone network init [OPTIONS] --out <dir>

Options:
      --out <dir>


      --masternodes <n>
          [default: 4]

      --period <n>
          [default: 2]

      --chain-id <n>
          [default: 1337]

      --base-port <n>
          [default: 30303]

      --v2
          Start in XDPoS V2 (switchBlock 0) instead of V1 with the switch at block 2700. A V1 chain of more than one masternode stops after its first checkpoint, block 900 (later V1 blocks need an M2 co-signature), unless V2 starts there (--switch-block 900).

      --switch-block <block>
          The XDPoS V2 switch block: 0 (as --v2) or 900 (V1 for the first epoch, then V2). A later switch is refused: V1 blocks after the first epoch need an M2 co-signature, which the producer does not build.

      --upgrades <profile>
          Upgrade schedule. private-latest (default): the canonical WP v0.5 ladder on 900-block epochs through block 10,800, with mainnet tokenomics and a 420,000,000 genesis gas limit, as XDC mainnet's block 1. all: every upgrade XDC mainnet has, then Prague (1100) and Osaka (1200). mainnet: the mainnet upgrades only, in mainnet order, 100 blocks apart (block 100 to 1000), and none it lacks; XDPoS reward and V2 config from mainnet. devnet: the pinned geth-XDC devnet schedule (for geth-XDC peers). private-latest: the same canonical ladder, V1 to block 900 and V2 from 901.

          [default: private-latest]
          [possible values: devnet, mainnet, all, private-latest]

      --keys <DIR>
          Key sets made beforehand instead of fresh ones: DIR/v<i>/validator.key (hex secp256k1 secret) for masternode i from 0; with --pq also DIR/password (mode 0600) and DIR/pq/<address>-{seal,vote,timeout}.json. A DIR/v<masternodes> set is refused.

      --faucet <ADDR[:WEI]>
          With --upgrades private-latest: one more funded genesis account, 0x or xdc address, at most 1,000,000 XDC (10^24 wei, the default when WEI is left out), carved from the treasury. A larger amount is refused before any file is written.

      --treasury <ADDR>
          Required: the operator account that holds XDC mainnet's total supply less the 0x88 stakes (10,000,000 XDC per masternode) and the test funds (the dev account and --faucet, at most 10,000,000 XDC together). Never the zero address or mainnet's supply holder or foundation wallet.

      --foundation <ADDR>
          The foundation wallet that receives 10% of each reward (XDPoS foudationWalletAddr). Default: the devnet genesis's. Never the zero address.

      --rewards <profile>
          Epoch reward and V2 tier rewards. mainnet (default): XDC mainnet's (5,000 XDC per 900-block checkpoint, tier rewards 0). devnet: opt-in for upgrade tests with --upgrades devnet or private-latest, the devnet fork table's (7,125 XDC, tier rewards from round 50,000); NOT mainnet-like, forks.json and the output say so.

          [default: mainnet]
          [possible values: mainnet, devnet]

  -h, --help
          Print help
```
