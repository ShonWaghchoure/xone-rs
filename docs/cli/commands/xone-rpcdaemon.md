# xone rpcdaemon

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run a read-only JSON-RPC worker in a separate process. With --datadir it reads chain.mdbx and the segment files of a datadir directly, also while the node writes it; with --rpc.state-url it asks the node's authenticated pinned state service. Killing this process does not stop the node.

Usage: xone rpcdaemon [OPTIONS]

Options:
      --rpc.state-url <addr-or-path>
          State service address (host:port) or Unix socket path: proxy mode

      --rpc.state-token <token>
          Shared token; default is <datadir>/rpc-state.token

      --datadir <dir>
          Without --rpc.state-url: serve this datadir read-only. With it: where rpc-state.token is read (default: xone-data)

      --http.addr <addr>
          HTTP listen address (default 127.0.0.1)

      --http.port <port>
          HTTP listen port (default 8545)

      --http.api <list>
          --datadir: namespaces to serve, comma separated (default eth,net,web3,trace,debug,ots,overlay,txpool). Writing and signing methods are never served.

      --ws
          --datadir: also serve WebSocket on the HTTP port

      --rpc.tx-forward-url <url>
          --datadir: forward eth_sendRawTransaction to this endpoint (else it is not served)

      --rpc.state-pool-size <n>
          Proxy mode: state service connections kept open (default 16; 0 opens one per request)

      --rpc.state-idle-timeout <secs>
          Proxy mode: close a kept connection idle this long (default 25; the state service drops one after 30)

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis).

      --chainspec <file>
          Fork table of a private chain (as --chainspec).

      --network <name>
          Built-in XDC network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, apothem, devnet, net2040]

      --chain <name>
          Built-in Ethereum network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, sepolia, hoodi]

  -h, --help
          Print help
```
