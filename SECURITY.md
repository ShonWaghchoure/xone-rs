# Security policy

## Reporting

Do not file a public issue, discussion or pull request for a vulnerability.

Report it privately through the GitHub form (Security tab, "Report a vulnerability": https://github.com/xOneSH/xone-rs/security/advisories/new) or by email to hello@xone.sh with `xOneRS security` in the subject. Include the version (`xone --version`), the affected component, the steps to reproduce, and the impact you expect. Encrypt it if you can; ask for a key in a first short message.

## Scope

In scope: the `xone` node and its crates in this repository (consensus, execution, state, sync, P2P, RPC and Engine API, the signer and remote-signer envelope), the release artifacts, and the scripts under `ops/` and `ci/` that build or install them.

Out of scope: nodes, RPC endpoints and test networks run by others; other XDC clients; findings that need a host that is already compromised; denial of service by traffic volume alone.

## Release signatures

A signed release has `SHA256SUMS.minisig`, a minisign signature over `SHA256SUMS`. Four release public keys are trusted; both are pinned in this repository and in every build from v0.2.14:

| Key id | Public key file | Use |
|---|---|---|
| `B0E836A61C935FB1` | `keys/xone-release.minisign.pub` | primary key; no published release is signed with it yet |
| `0284F88EE0FDBA19` | `keys/xone-release-2026-v1.minisign.pub` | first key; signed v0.2.11, v0.2.12 and v0.2.13, and stays trusted |
| `9B4444AC58D1E48A` | `keys/xone-release-2026-v2.minisign.pub` | 2026 v2 key; pinned beside the primary and the first key, which stay trusted |
| `E5AFAF5A3CE3E869` | `keys/xone-release-2026-v3.minisign.pub` | 2026 v3 key; signed v0.2.22-2; pinned beside the earlier keys, which stay trusted |

`keys/xone-release.minisign.backup.pub` (`FBDFDB52E30E8421`) is a backup key kept for rotation. It signs nothing, and neither `xone upgrade` nor the installer trusts it.

To check a signed release:

```sh
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -p keys/xone-release-2026-v1.minisign.pub
sha256sum -c SHA256SUMS
```

minisign prints the key id of the signature; it must be one of the trusted keys above. A release without `SHA256SUMS.minisig` is unsigned: v0.2.14 to v0.2.19 were published with `SHA256SUMS` and no signature, as were v0.2.10 and earlier. For an unsigned release, `SHA256SUMS` shows only that the files match each other, not who built them. Details: `docs/ops/release.md`.

## Supported versions

| Version | Security fixes |
|---|---|
| Latest `0.2.x` release | Yes |
| The release before it | Yes, for 30 days after the latest release |
| Older | No: upgrade |

## Response

- Acknowledgement in 3 working days.
- Triage and severity in 10 working days.
- Coordinated disclosure: a fix and a public advisory within 90 days of the report, earlier when a fix ships, later only by agreement with the reporter. A fixed report ends as a signed client advisory (`docs/ops/advisories.md`).
- Reporters are credited in the advisory unless they ask not to be.
