# skill-db-sync
Offline fingerprint corpus ingestion: DeFiHackLabs + Solodit + rekt.

## Refresh
1. `git clone --depth 1` (or pull) the three mirrors into
   `$DATA_DIR/corpus/ext/{defihacklabs,solodit,rekt}` — pinned by HEAD sha256:
   write `corpus-pin.json` = {repo, commit, sha256(tar), fetched_at}.
2. Index pass: extract per-PoC {chain, attack class, vulnerable-call signature,
   loss_usd, affected-contract factories} into the qaccs corpus schema
   (families/selectors/topics hashed, nothing hand-typed).
3. `cybernetics.corpus_fingerprint` consumes the merged index; targets with
   selector+topic co-hits surface as "family that paid once, unpatched kin"。
4. Refresh on demand via `mission_run pack=db-sync` (crawler waves), never
   at import time; whole flow is offline-safe against a packed mirror.
## Pinning rule
Every subsequent fingerprint cites corpus-pin commit; unpinned hits degrade
to UNVERIFIED by the mission enforcement contract.
