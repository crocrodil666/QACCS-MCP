# skill-oracle-staleness
Stale-oracle mispricing fill detector (AMM/RFQ hybrid engines).

## Detect
1. Locate price field + `last_update_slot/timestamp` in the pool state
   (POOLSTAT offsets 72/80 for dark-amm-family programs).
2. Measure age in slots vs live `getSlot`. Age > venue's own guard threshold
   (strings like "Oracle stale, returning 0") means QUOTE-path protection
   exists; check whether FILL-path re-verifies or trusts cached ticks
   (tail-cache zones ~1120-1350 in 2048B state maps).
3. Compute bps deviation of stale venue price vs a second venue (Jupiter
   route outAmount / CLMM spot / AMM reserves).
4. Size the swap to the per-pool inventory cap (tier bands, e.g. 400/2000/
   2500/5000 constant ladder) — never above the pool's deepest bank.
## Net rule
net = (fair_receive - quoted_receive) - fees - price_impact - gas.
Require trace-sourced receive; replay at two slots before labeling PROVEN.
