# FCT-ForgeProof

Look up public FCT-ForgeProof receipts and check the public hash chain. The plugin connects to `https://forgeproof.flyingcloudtech.com/mcp`, which is read-only and needs no account or token.

## Install

In Claude Code 2.1.275 or later, enter this command at the interactive prompt.

```text
/plugin install fct-forgeproof --marketplace FlyingCloudTech/fct-forgeproof-distribution
```

This installs the read-only plugin directly from Flying Cloud Technology's repository.

## Tools

- `forgeproof_lookup` returns one receipt by numeric ID or 64-character entry hash.
- `forgeproof_verify_chain` returns an integrity summary with entry counts.

Try: "Look up ForgeProof receipt 1017."

## Limits

Results are reported by the ForgeProof server and are not independent proof. They do not show that content is safe or accurate, who wrote it, or where it was produced. The plugin cannot create, change or delete receipts.

## Privacy

The receipt ID or hash you ask about is sent to the ForgeProof server. Do not include confidential content in a lookup. See the [privacy policy](https://www.flyingcloudtech.com/privacy-policy/) and [contact page](https://www.flyingcloudtech.com/lets-meet/).
