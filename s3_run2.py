import json, s3_a, s3_b, s3_c
from s3_a import R, put, infra
for name in ("e61","e62","e63","e64","e65","e66","e67"):
    try: getattr(s3_a, name)()
    except Exception as ex: infra(name[1:], ex, "n/a")
out = {k: R[k] for k in sorted(R)}
open("RESULTS_series3.json","w",encoding="utf-8").write(json.dumps(out, indent=1))
import collections; print(collections.Counter(v["verdict"] for v in R.values()), len(R))
for k in ("70","72"): print(k, R[k]["verdict"], json.dumps(R[k]["numbers"])[:90])
