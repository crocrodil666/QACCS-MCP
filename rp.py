import urllib.request
from app import ngen
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
b=urllib.request.urlopen(urllib.request.Request("https://apidocs.ripio.com/",headers={"User-Agent":UA}),timeout=15).read()
r=ngen.scan(b)
print("bytes",len(b),"count",r["count"],"proved",r["proved"])
for h in r["hits"][:6]: print(h["kind"], h["offset"], h.get("address") or h.get("value"))
