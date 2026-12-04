import json, time
import urllib.request

from app.agent import toolbelt

HOSTS = ["internal-tools.pdax.ph", "eot.buda.com", "testnet.valr.com", "api-webconfig.valr.com",
         "demo.kuna.io", "broker-admin.stage.coins.co.th", "merchant-api.stage.coins.co.th",
         "payment-integration.stage.coins.co.th", "staging.bitkub.com", "sandbox.bitkub.com",
         "nonprod.bitkub.com", "ms-tools-api.bitkub.com", "banking-bay-webhook.bitkub.com",
         "sandbox.api.yellowcard.io", "staging.portal.yellowcard.io", "mtls.api.yellowcard.io",
         "test.buda.com", "sandbox-b2b.ripio.com", "apidocs.ripio.com"]
T = toolbelt()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
rows = []


def call(name, args):
    try:
        return T.invoke("mcp." + name, args)
    except Exception as e:
        return {"ok": False, "summary": f"ERR {e}", "data": {}}


def fetch_js(url):
    try:
        r = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        with urllib.request.urlopen(r, timeout=12) as x:
            ct = (x.headers.get("content-type") or "").lower()
            b = x.read(400000)
        if "javascript" in ct or b.lstrip()[:20].startswith((b"!", b"var", b"function", b"(function", b"import")):
            return b
        return b""
    except Exception:
        return b""


def best_bundle(h, scripts):
    for js in (scripts or [])[:5]:
        u = js if js.startswith("http") else f"https://{h}{js if js.startswith('/') else '/' + js}"
        b = fetch_js(u)
        if len(b) > 2000:
            return b
    return b""


for h in HOSTS:
    rec = {"host": h}
    sc = call("phalanx.scope", {"target": h, "allowed": h})
    rec["scope"] = sc.get("data", {}).get("in_scope")
    fs = call("ngen.frontscan", {"url": f"https://{h}/"})
    d = fs.get("data", {})
    rec["http"] = d.get("http")
    rec["scripts"] = len(d.get("scripts") or [])
    rec["apis"] = len(d.get("api_paths") or [])
    rec["csp"] = bool(d.get("csp"))
    # mine page HTML *and* the best bundle
    page = fetch_js(f"https://{h}/") or b""
    if not page:
        try:
            page = urllib.request.urlopen(urllib.request.Request(
                f"https://{h}/", headers={"User-Agent": UA}), timeout=12).read(300000)
        except Exception:
            page = b""
    blob = best_bundle(h, d.get("scripts"))
    src = (page + b"\n" + blob).decode("utf-8", "replace")[:200000]
    if src:
        am = call("phalanx.apiminer", {"source": src})
        rec["mine_paths"] = len(am.get("data", {}).get("paths") or [])
        rec["jwt"] = am.get("data", {}).get("jwt_count")
        rec["sample_paths"] = (am.get("data", {}).get("paths") or [])[:4]
        xr = call("phalanx.xray", {"b64": __import__("base64").b64encode(blob[:65536]).decode()})
        rec["hot_zones"] = xr.get("data", {}).get("hot")
        mg = call("ngen.keyscan", {"source": src})
        rec["keycand"] = mg.get("data", {}).get("count")
        rec["proved"] = mg.get("data", {}).get("proved")
        rec["bundle_bytes"] = len(blob)
    rows.append(rec)
    print(json.dumps(rec))
    time.sleep(1)

json.dump(rows, open("targets_tools.json", "w"), indent=1)
