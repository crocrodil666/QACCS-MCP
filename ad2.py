from app.agent import toolbelt
import urllib.request
b=urllib.request.urlopen(urllib.request.Request("https://paribu.com/",headers={"User-Agent":"Mozilla/5.0"}),timeout=12).read()
r=toolbelt().invoke("mcp.phalanx.apiminer",{"source":b.decode("utf-8","replace")[:200000]})
print(r["ok"], r["summary"])
print((r["data"].get("paths") or [])[:5])
