import json
from app import toolchain
v = toolchain.versions()
print("PRESENT:", sorted(v["present"]))
print("MISSING:", sorted(v["missing"]))
from app.registry import TOOLS
print("TOOLS:", len(TOOLS))
from app import doctrine
print("CHARTER_OK:", doctrine.charter_check()["ok"])
