# ForgeProof public verification: data and boundaries

This technical product notice supplements Flying Cloud Technology's [privacy policy](https://www.flyingcloudtech.com/privacy-policy/). It describes the read-only ForgeProof marketplace integration, not a separate contract or a promise that public records are anonymous.

- The MCP connector sends the receipt ID or 64-digit entry hash the user requests to the HTTPS ForgeProof service. The chain-check tool takes no arguments. It does not need a token, local file access, commands, or hooks. The public endpoint has two read-only tools.
- Public lookup exposes cryptographic receipt values and declared model/provider/country, not private source filenames or paths. These values can still reveal activity or enable a person who already possesses matching content to test its hash. Do not submit confidential content, identifying data, or secrets to public verification.
- The chain-check tool returns aggregate integrity and entry counts. The server verifies the ledger; its summary is not itself proof of authorship, provider location, or model identity.
- Full lifecycle envelopes are restricted to existing authorized viewers, except for the exact deliberately published First Proof sample. Anonymous summary fields are not a new signed envelope. Stored signed receipts remain unchanged.
- The core service is designed for durable signed records; publication of a hash or other signed declaration cannot be treated as anonymization or assumed erasable. For data rights, retention questions, or support, use the corporate privacy policy and contact channels.
- Code and distribution assets are under Apache 2.0; the license does not grant permission to submit protected third-party data.

Product site: https://forgeproof.flyingcloudtech.com/
