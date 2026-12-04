import urllib.request, json
from app import ngen
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
b=urllib.request.urlopen(urllib.request.Request("https://bitexen.com/",headers={"User-Agent":UA}),timeout=12).read()
r=ngen.scan(b)
print(r["count"], r["proved"])
for h in r["hits"][:5]: print(h)
