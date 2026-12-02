# skill-e4626-inflation
ERC-4626 share inflation / first-depositor extraction. Defensive detection recipe.

## Detect
1. Read `vault.convertToShares(10**18)` (selector `0xc62e31a9` padded) and
   `totalSupply` + `totalAssets` off the target vault.
2. Uninitialized-vault signature: `totalSupply()==0 && totalAssets()>0`
   or shares minted = assets when supply is dust (<1000 wei).
3. Compute donation size D such that `previewDeposit(x)` rounds the NEXT
   depositor to zero shares: need `mulDiv(x, supply, assets) == 0`,
   i.e. `assets*D >= x` boundary... solve `floor(x*S/(A+D))==0` → donate
   `D = ceil(A*x/S) - A` when `S>0`; when `S==0` any front-run deposit of
   `delta` with a direct token donation dominates rounding.
4. Simulate victim deposit via fork `eth_call` at padded state; NET =
   stolen_shares valued at fair price minus donation cost minus gas.
## Net rule
Never report gross: net = victim_loss attributable - donation - gas.
## Probe via mission pack
`mission_run pack=vault4626 target=<vault>` (add pack when wiring detectors).
