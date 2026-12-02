import app.tools
from app.registry import call_tool
import json
r = call_tool("ability.middleware_execute", {})
for row in r["data"]["rows"]:
    print(row["language"], row["mode"], row["agreement"], str(row.get("error", ""))[:80])
f = call_tool("ability.evm_fork_up", {"timeout": 40})
print("FORK", f["ok"], f["data"].get("endpoint"), f["data"].get("mode"))
if f["data"].get("ready"):
    ep = f["data"]["endpoint"]
    s = call_tool("ability.evm_sign_tx", {"seed": "acc", "endpoint": ep, "value_wei": 1})
    d = s["data"]
    print("SIGN", d.get("signed"), d.get("address_matches_keyring"), d.get("simulated"), d.get("broadcast_gate", {}).get("allowed"))
    b = call_tool("ability.dry_run_gate", {"chain": "evm", "seed": "acc", "endpoint": ep, "value_wei": 10**18, "max_spend_wei": 0, "broadcast": True})
    print("GATE", b["data"].get("decision"), b["data"].get("broadcast", {}).get("sent"))
sv = call_tool("ability.solana_fork_up", {"timeout": 90})
print("SFORK", sv["ok"], sv["data"].get("endpoint"), sv["data"].get("mode"))
