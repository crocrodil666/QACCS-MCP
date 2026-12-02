import json, time, sys
sys.path.insert(0, r"C:\Users\KATHY\.cline\data\workspaces\chat\qaccs-mcp")
from app import missions  # noqa: E402

t0 = time.perf_counter()
d = missions.mission_run(
    target="BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi", pack="poolstat",
    rpc_url="https://api.mainnet-beta.solana.com", max_wall=15.0, workers=8)
wall = (time.perf_counter() - t0) * 1000
print("wall_ms:", d["wall_ms"], "external:", round(wall))
print("speed_met:", d["speed_contract"]["met"], "always_complete:",
      d["enforcement"]["always_complete"])
print("verdict_counts:", d["verdict_counts"])
for r in d["results"]:
    print(f"  #{r['cycle']:>2} {r['name']:<16} {r['verdict']:<10} "
          f"{r['duration_ms']:>5}ms evid={json.dumps(r['evidence'])[:90]}")
print("next:", d["next_actions"])
