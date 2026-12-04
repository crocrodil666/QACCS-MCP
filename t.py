from app.agent import toolbelt
t = toolbelt()
print([n for n in t.names() if 'ngen' in n])
r = t.invoke("mcp.ngen.endpointforge", {"host": "remitano.com"})
print(r["ok"], r["summary"])
print(r["data"].get("real"))
