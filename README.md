# FCT-ForgeProof Distribution

Flying Cloud Technology's public read-only verification integrations for ForgeProof.

- Production: https://forgeproof.flyingcloudtech.com/
- MCP endpoint: https://forgeproof.flyingcloudtech.com/mcp
- First Proof Lab: https://forgeproof.flyingcloudtech.com/first-proof.html
- GitHub Action: https://github.com/FlyingCloudTech/fct-forgeproof-verify
- MCP registry metadata: [server.json](server.json), GitHub organization namespace.
- [MCP client configuration examples](clients/README.md)
- [Node audit and doctor package](npm/README.md), [Python lookup package](python/README.md)
- [Static First Proof Lab](space/README.md)

The Python client retrieves receipts; retrieval is not cryptographic verification. The Node audit checks evidence using its documented trust and artifact options. Never provide a protected API token to the public MCP endpoint.

Licensing: Apache-2.0; see LICENSE and NOTICE. Publication in any package registry or marketplace must be checked with that registry. Public source and release assets are not marketplace listings.

## Publisher submission
[Marketplace preparation and setup](marketplace/README.md), including a manual PyPI trusted-publisher workflow and read-only Grok Build / Cursor plugin configuration. Public registry listings must be confirmed by the individual publisher; this repository does not imply marketplace approval.
