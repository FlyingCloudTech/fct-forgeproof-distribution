# FCT-ForgeProof Distribution

Flying Cloud Technology's public read-only verification integrations for ForgeProof.

- Production: https://forgeproof.flyingcloudtech.com/
- MCP endpoint: https://forgeproof.flyingcloudtech.com/mcp
- First Proof Lab: https://forgeproof.flyingcloudtech.com/first-proof.html
- [FCT-ForgeProof Verify on GitHub Marketplace](https://github.com/marketplace/actions/fct-forgeproof-verify) checks a build artifact against a signed receipt, with [public source code](https://github.com/FlyingCloudTech/fct-forgeproof-verify).
- MCP registry metadata: [server.json](server.json), GitHub organization namespace.
- [MCP client configuration examples](clients/README.md)
- [Node audit and doctor package](npm/README.md), [Python lookup package](python/README.md)
- [Static First Proof Lab](space/README.md)

The Python client retrieves receipts; retrieval is not cryptographic verification. The Node audit checks evidence using its documented trust and artifact options. Never provide a protected API token to the public MCP endpoint.

Licensing: Apache-2.0; see LICENSE and NOTICE. Publication in any package registry or marketplace must be checked with that registry. Public source and release assets are not marketplace listings.

## Install the plugins directly

Both plugins use the same read-only ForgeProof service. These commands install them directly from Flying Cloud Technology’s repository. Official directory reviews are separate.

### Codex CLI

```sh
codex plugin marketplace add FlyingCloudTech/fct-forgeproof-distribution
codex plugin add fct-forgeproof@flyingcloudtech
```

### Claude Code CLI

```sh
claude plugin install fct-forgeproof --marketplace FlyingCloudTech/fct-forgeproof-distribution
```

### Try either plugin

```text
Look up ForgeProof receipt 1017.
```

## Publisher submission
[Marketplace preparation and setup](marketplace/README.md), including a manual PyPI trusted-publisher workflow and read-only Grok Build / Cursor plugin configuration. Public registry listings must be confirmed by the individual publisher; this repository does not imply marketplace approval.

## Public verification and privacy

Public receipt lookup retains the signature, public key, file hash, signed time and signed declarations required to check receipt consistency. Private filenames and paths are replaced by neutral display labels. The public MCP chain tool returns a compact integrity/count summary; the existing public chain API retains redacted verification rows for compatibility. The original signed ledger is not rewritten.

Canonical lifecycle evidence is available to authorized receipt viewers. Anonymous lifecycle views disclose a summary, not a newly signed or independently verifiable canonical payload. The five exact signed First Proof example envelopes already deliberately published in the First Proof Lab remain publicly verifiable. See the [verification privacy notice](marketplace/VERIFICATION-PRIVACY.md), [Flying Cloud Technology privacy policy](https://www.flyingcloudtech.com/privacy-policy/) and [contact page](https://www.flyingcloudtech.com/contact/).
