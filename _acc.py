from app.registry import TOOLS
from app import doctrine, toolchain
print("TOOLS", len(TOOLS))
print("CHARTER_OK", doctrine.charter_check()["ok"])
v = toolchain.versions()
print("BINARIES", len(v["present"]), "MISSING", v["missing"])
import app.tools
from app.registry import call_tool
r = call_tool("ability.middleware_execute", {})
rows = r["data"].get("rows", [])
nums = [x["agreement"] for x in rows if x["agreement"] is not None]
print("MW_AGREE", len(nums), "/7 agreement-mean", r["data"].get("agreement"))
r2 = call_tool("ability.keyring", {"backend": "evm", "seed": "acceptance"})
print("KEYRING", r2["ok"], r2["data"].get("identifiers", {}).get("evm", {}).get("identifier", "")[:12])
