# FCT-ForgeProof client examples

Connect an MCP client to the public, read-only FCT-ForgeProof server from Flying Cloud Technology.

- Official endpoint: `https://forgeproof.flyingcloudtech.com/mcp`
- Transport: Streamable HTTP (`initialize`, `tools/list`, `tools/call`)
- Account, key or token: none needed for the tools below

These files are for local testing. Nothing here installs itself, and no marketplace listing is implied.

## Tools

| Tool | Arguments | Purpose |
| --- | --- | --- |
| `forgeproof_lookup` | `{"q":"1017"}` | Look up a receipt by numeric ID (sent as a string) or 64-character hex entry hash |
| `forgeproof_verify_chain` | `{}` | Check the receipt chain |

Receipt #1017 is a sample only. Use your own receipt ID for real checks.

## Configure

Merge the example into any existing config rather than overwriting it.

| Client | Example | Destination |
| --- | --- | --- |
| Cursor | `cursor.json` | `.cursor/mcp.json` |
| VS Code | `vscode.json` | `.vscode/mcp.json` |
| Claude Code | `claude.json` | `.mcp.json` in the project root |
| Codex | `codex.toml` | `~/.codex/config.toml` |

Restart or reload the client, then approve the server if prompted. For agents that support skills, copy `skills/fct-forgeproof/` into that agent's skills directory.

## Verify the connection

1. Confirm the configured host is exactly `forgeproof.flyingcloudtech.com`, over HTTPS.
2. Optionally, test the handshake directly:

```sh
curl -i https://forgeproof.flyingcloudtech.com/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"local-test","version":"1.0.0"}}}'
```

3. List tools in the client and confirm both names above appear.
4. Call `forgeproof_lookup` with `{"q":"1017"}`, then `forgeproof_verify_chain` with `{}`.
5. Read the raw tool results. Do not rely on an agent's summary alone.

## Check a file

1. Compute the SHA-256 of the file's raw bytes locally and keep only the 64-digit digest, in lowercase:
   - Linux: `sha256sum FILE`
   - macOS: `shasum -a 256 FILE`
   - PowerShell: `(Get-FileHash -Algorithm SHA256 -LiteralPath FILE).Hash.ToLowerInvariant()`
2. Take a copy of the receipt's `fileHash`. Remove one leading `sha256:` if present, matching that prefix exactly. What remains must be exactly 64 hex digits; convert them to lowercase.
3. The file matches only if all 64 digits are equal. If `fileHash` is missing or malformed, the check fails: report the file as not verified.

Remove the prefix and change case for this file comparison only. When recomputing `entryHash` or verifying a signature, use the original `fileHash` exactly as returned, including any prefix.

`entryHash` identifies a ledger entry. It is not the file hash, so never compare a file with it.

## Limits

- A matching hash shows file integrity against the receipt. It does not show that a file is safe, accurate or lawful.
- A receipt cannot establish where a file or person is or was.
- A valid chain does not prove that a particular file matches a receipt.
- Lookup and chain results are what the server reports, not independent proof.
- A signature checked only with the key supplied by the receipt shows self-consistency, not who issued it. Proving the issuer requires a public key pinned from a source independent of the receipt.
- A failed request or missing receipt is not evidence of tampering.

## Security

The legacy protected endpoint uses custom access and is not covered by these examples. Never put secrets in these configs, prompts or tool arguments.
