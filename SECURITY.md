# Security

## Report a vulnerability

Email Hauke Jung privately at [hauke.jung@outlook.de](mailto:hauke.jung@outlook.de). Include the commit or version, the platform, steps to reproduce, and the impact. Use a throwaway vault with made-up entries. Keep real vaults, recovery kits, credentials and unredacted logs out of reports and public issues.

## Agent access

[Agent access](README.md#secrets-for-agents) applies to one device. Proxy only allows individually approved actions on one host per entry. Each action returns an issue title or selected JSON fields. A connection test returns only its status. The signed CLI sends only the operation arguments over XPC. The broker checks the target syntax, prompts for approval, then verifies the encrypted local binding before sending a bearer token. Only bind providers trusted to receive the token. Filtering cannot stop a malicious provider from encoding a credential in an allowed field.

Both peers require Riegel's team and bundle identifiers and reject the debug entitlement. A local program can invoke the real CLI and trigger a prompt.

Discovery requires separate approval and returns fixed command templates. A temporary session authorizes repeated use of one exact read over one XPC connection. The broker retains the token in memory and checks the active vault, encrypted file fingerprint, lock state and deadlines before and after each read. A process with access to the CLI's input and output can use that approval. Keep those streams private. Lock Riegel to revoke access. A request already sent to a provider cannot be recalled.

All returned API data is untrusted content. The desktop app can still read the token. Older clients, other devices and code with access to Riegel's process are outside this protection. Switching to Off or Environment permits ordinary password reads again.

With Environment, the approved command receives plaintext values. Output masking reduces accidental disclosure. Only approve commands you trust, including any scripts they load. If a credential escapes, revoke it with the provider. Turning off access prevents future runs from receiving it.

## Review status

This source preview has no published independent security audit. The [sync protocol](docs/sync-protocol.md) describes the threat model, accepted limits, and tests for pairing, device removal, and recovery. The [security model](README.md#security-model) covers local storage, unlock methods, and browser access.
