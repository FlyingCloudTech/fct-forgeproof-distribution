# Publisher setup for FCT-ForgeProof

The accepted release and official MCP Registry entry are live; this directory prepares third-party publisher submission without making claims about listings that have not been approved. No credentials or paid services are required to run the read-only preflight.

## PyPI
- [Sign in and add a pending Trusted Publisher](https://pypi.org/manage/account/publishing/).
- Project name: `fct-forgeproof`
- Owner: `FlyingCloudTech`
- Repository: `fct-forgeproof-distribution`
- Workflow filename: `publish-pypi.yml`
- Environment: `pypi`

Run the manual workflow with `publish=false` to verify the two pinned release assets; only after enrollment run with `publish=true`. The official PyPI action emits publishing attestations, not build provenance. Before claiming success, read back both file digests from PyPI.

## npm
Download the accepted public tarball using `python3 marketplace/fetch-release.py node npm-release`. Authenticate as an authorized publisher for `@flyingcloudtech`, and use the verified tarball for the initial public publish:
```sh
npm login --registry=https://registry.npmjs.org
npm whoami --registry=https://registry.npmjs.org
npm publish npm-release/flyingcloudtech-forgeproof-1.0.0.tgz --access public --registry=https://registry.npmjs.org
```
The owner must have scope rights and complete npm 2FA. No credentials are committed. After initial publication, configure trusted publishing for subsequent versions if desired. Read back registry version and tarball digest before claiming completion.

## Hugging Face
Create a **public Static** Space named `fct-forgeproof` in an owner-authorized namespace. Use Apache-2.0 and upload only the existing files in [space/](../space/), including README, index.html, LICENSE and NOTICE. Static requires no paid compute. Verify the public running Space and the known proof record.

## Grok Build / Cursor
The public root [plugin manifest](../.cursor-plugin/plugin.json) and [MCP configuration](../mcp.json) contain only the live read-only remote MCP server. No credentials, commands, hooks or automatic actions. Submit the public repository URL at [Marketplace publish](https://cursor.com/marketplace/publish) after signing in and reviewing publisher terms. Manually test installation in a compatible client before submitting; listing is subject to review.

## ChatGPT / Claude
Use the existing remote endpoint `https://forgeproof.flyingcloudtech.com/mcp`, title FCT-ForgeProof, website and public repository above. Describe receipt lookup separately from cryptographic audit; do not promise truth of model identity or geography. Complete verified developer identity/domain, app review and required metadata in the respective publisher portals. Claude directory submission requires an already-eligible paid plan; do not buy an upgrade for this release. Direct configuration remains available while external review is pending.


## Direct Codex and Claude Code plugins

[Watch the 84-second MCP walkthrough](FCT-ForgeProof-MCP-Walkthrough.mp4) (MP4, 1 MB). The replay shows five public MCP calls made by a Perplexity test client and the expected responses to three requests that should make no call. It covers receipt 1017, chain integrity and withheld file paths. It does not test automatic tool selection in ChatGPT or Claude.

These are Flying Cloud Technology's repository-hosted read-only plugins, **not** approvals in the OpenAI or Anthropic directories. No directory submission, payment or developer-identity verification is implied.

- Codex: `codex plugin marketplace add FlyingCloudTech/fct-forgeproof-distribution` (then choose FCT-ForgeProof in the local plugin manager).
- Claude Code: `claude plugin marketplace add FlyingCloudTech/fct-forgeproof-distribution`, then `claude plugin install fct-forgeproof@flyingcloudtech` on a supported existing client.

The OpenAI submission ZIP can be reproduced without credentials:
```sh
python3 marketplace/build-openai-plugin.py
python3 marketplace/build-openai-plugin.py --live
```

The build checks local metadata, and the optional live run checks the two public MCP tools. It does not perform model-behavior evaluations, the provider's domain verification or tool scan, review, or approval. The linked corporate privacy policy, terms and support pages are existing public links; the [ForgeProof verification privacy notice](VERIFICATION-PRIVACY.md) explains the product-specific boundary. Corporate terms are not a new ForgeProof agreement; publisher acceptance of the terms URL is not established.

## GitHub Actions Marketplace

[FCT-ForgeProof Verify](https://github.com/marketplace/actions/fct-forgeproof-verify) checks a build artifact against a public ForgeProof receipt. See the [v1.0.0 release notes](https://github.com/FlyingCloudTech/fct-forgeproof-verify/releases/tag/v1.0.0) for details.

Add this step after your build creates the file. Use a runner that supports Node.js 24.

```yaml
- uses: FlyingCloudTech/fct-forgeproof-verify@0d5dc5761521641a8c5e053ed58dcc6ed0c5048b
  with:
    file: dist/artifact.zip
    receipt-id: "123"
    signer-spki-sha256: ${{ vars.FORGEPROOF_SIGNER_PIN }}
```

Replace the example path and receipt ID with your own. Set the `FORGEPROOF_SIGNER_PIN` configuration variable to the lowercase hex SHA-256 digest of the trusted signer's Ed25519 SPKI DER public key. Get that value through a trusted channel and never copy it from the receipt.

The file stays on the runner. The lookup sends only the receipt ID. The action checks the file digest, entry hash and signature against your pinned key. It does not check earlier chain links or prove who wrote the file.
