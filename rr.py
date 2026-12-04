import urllib.request, time
from app import ngen
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
b=urllib.request.urlopen(urllib.request.Request("https://apidocs.ripio.com/",headers={"User-Agent":UA}),timeout=15).read()
h=ngen.scan(b)["hits"][0]
row="\t".join(["evm", h["address"], "0", "0.00", "0x"+h["value"], "hex", "E9-bundle@apidocs.ripio.com", "ripio", time.strftime("%H:%M")])+"\n"
open("../_pentest/sol/found_row.tsv","w",encoding="utf-8").write(row)
print(row)
