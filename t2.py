from app.agent import toolbelt
t = toolbelt()
r = t.invoke("mcp.ngen.keyscan", {"source": "wallet=0x0000000000000000000000000000000000000000000000000000000000000001"})
print("keyscan", r["ok"], r["summary"], r["data"]["hits"][0]["address"] if r["data"].get("hits") else None)
r2 = t.invoke("mcp.ngen.frontscan", {"url": "https://btcturk.com/"})
print("frontscan", r2["ok"], r2["summary"][:80])
print("scripts", len(r2["data"].get("scripts") or []), "apis", (r2["data"].get("api_paths") or [])[:3])
