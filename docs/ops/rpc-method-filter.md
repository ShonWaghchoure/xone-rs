# RPC method filter

`--rpc.method-filter <file>` refuses RPC methods for every HTTP and WebSocket caller, with or without
a JWT. The flag is off by default. The file is read at start; to apply a change, restart the node.

**It does not protect the IPC socket or the Engine API.** The IPC sockets are local files with mode 0600,
and a wrong rule on the Engine API could stop the node from following its chain. `--rpc.acl` does not
apply to IPC either.

## File

One rule per line. Blank lines and lines that start with `#` are ignored.

```text
# heavy methods
deny eth_getProof
deny debug_*
```

- A method is an exact name, or a prefix that ends in `*`. `*` alone is every method. Names are
  case-sensitive. Regular expressions are not supported.
- `deny` wins over `allow`, in any order.
- If the file has an `allow` rule, every method that no `allow` rule matches is refused.
- With `--rpc.acl`, a method must pass both.

A refused call gets error `-32601`. In a batch, only the refused calls fail. A missing file, a file
without rules and a bad line stop the start, and `xone checkconfig` reports them. A rule that matches no
method of this build gives a warning, because it is probably a typing error.

`rpc_modules` and `rpc.discover` still list refused methods, as they do with `--rpc.acl`. The list does not
show whether the filter works; call the method to check.

The filter also applies to `rpc_endpoints`, to a listener that `admin_startHTTP` or `admin_startWS`
opens, and to the status RPC that answers during a snapshot download.

## Block all logs

`deny eth_getLogs` alone is not enough: other methods return the same logs. This file refuses them in
the `eth` namespace:

```text
deny eth_getLogs*
deny eth_newFilter
deny eth_getFilterLogs*
deny eth_getFilterChanges*
deny eth_subscribe
deny eth_getTransactionReceipt
deny eth_getBlockReceipts
deny eth_getTransactionAndReceiptProof
deny eth_simulateV1
deny eth_sendRawTransactionSync
```

This has side effects:

- Wallets need `eth_getTransactionReceipt` to see that a transaction is confirmed. If only the log scans
  are the problem, leave the last five lines out.
- `eth_getFilterChanges` also serves block and pending transaction filters.
- `eth_subscribe` also serves `newHeads`.

Other namespaces return logs too, for example `erigon_getLogs`, `overlay_getLogs`, `admin_subscribe`,
`debug_getRawReceipts`, `proof_getTransactionReceipt` and the `trace_*`, `ots_*` and `xdc_*` methods. Do
not enable them in `--http.api` and `--ws.api`, or use a list of allowed methods. New methods of a later
release stay closed with such a list:

```text
allow eth_chainId
allow eth_blockNumber
allow eth_getBlockByNumber
allow eth_getBalance
allow eth_getTransactionCount
allow eth_call
allow eth_estimateGas
allow eth_gasPrice
allow eth_sendRawTransaction
allow net_version
```

## GraphQL

With an `allow` rule, `/graphql` needs `allow graphql`. A document that selects a field below is refused
before it runs if any method beside the field is refused.

| Field | Methods |
|---|---|
| `logs` of a query or a block | `eth_getLogs` |
| `logs` of a transaction | `eth_getLogs`, `eth_getTransactionReceipt` |
| `call`, `estimateGas` | `eth_call`, `eth_estimateGas` |
| `block` of a query | `eth_getBlockByNumber`, `eth_getBlockByHash` |
| `blocks` | `eth_getBlockByNumber` |
| `parent` of a block, `block` of a transaction | `eth_getBlockByHash` |
| `ommers`, `ommerAt` | `eth_getUncleByBlockHashAndIndex` |
| `transaction` | `eth_getTransactionByHash` |
| `status`, `gasUsed`, `cumulativeGasUsed`, `effectiveGasPrice`, `createdContract` of a transaction | `eth_getTransactionReceipt` |
| `rawReceipt` | `debug_getRawReceipts` |
| `rawHeader`, `raw` of a block | `debug_getRawHeader`, `debug_getRawBlock` |
| `raw` of a transaction | `eth_getRawTransactionByHash` |
| `balance`, `transactionCount`, `code`, `storage` of an account | `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` |
| `transactions`, `transactionCount` of `pending` | `txpool_content`, `txpool_status` |
| `gasPrice`, `maxPriorityFeePerGas`, `syncing`, `chainID` | `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `eth_syncing`, `eth_chainId` |
| `sendRawTransaction` | `eth_sendRawTransaction` |

The other fields repeat data that is already in the reply for their parent object. For example, a block
contains its transactions, so `deny eth_getTransactionByHash` does not hide them.
