# skill-key-leak
Client-bundle key leakage → funded-key derivation, containment checked defensively.

## Hunt
1. Fetch JS bundles of the target frontend (surface_map domain; probe
   /static/js, /_next/static, /assets).
2. For every bundle resolve `//# sourceMappingURL=` (inline or .map fetch).
3. Grep sources+sourcemaps against the pattern corpus:
   - Solana: `[1-9A-HJ-NP-Za-km-z]{87,88}` base58 keypairs,
     `[0-9]+][:]` seed arrays, `phantom|solflare` mnemonic patterns,
     `Helmuth|deploy` id.json shapes.
   - EVM: `0x[a-fA-F0-9]{64}` near words `private|pk|key|seed|secret`.
4. Derive addresses offline (Ed25519 sha512-left / secp256k1) — never transmit
   the secret anywhere; check target-chain balance + role graph read-only.
5. Test sign capability ONLY on an ephemeral fork (impersonate or sign with
   fork-staged clone); mainnet signature use requires operator authorization.
## Containment note
Report balance exposure + authority reach (which vaults/pools the key moves)
without broadcasting. rotate recommendation mandatory in the finding.
