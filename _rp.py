import base58, traceback
from solders.keypair import Keypair
kp = Keypair.from_seed(bytes(range(32)))
b58 = base58.b58encode(bytes(kp)).decode()
print("LEN", len(b58), repr(b58[:12]), repr(b58[-6:]))
from app import cybernetics
scan = cybernetics.secret_scan(f"WALLET_SECRET={b58}")
print("KINDS", [(f["kind"], f.get("controls_pubkey","")[:8]) for f in scan["findings"]])
# evm sign repro
from eth_account import Account
import hashlib
pk = "0x" + hashlib.sha256(b"qaccs-ability-keyring/evm/x").hexdigest()
a = Account.from_key(pk)
tx = {"nonce": 0, "gas": 21000, "gasPrice": 10, "chainId": 31337, "value": 1, "to": "0x"+"11"*20, "data": "0x"}
try:
    s = a.sign_transaction(tx)
    print("SIGN_OK", hex(s.r)[:10])
except Exception as e:
    traceback.print_exc()
import app.tools
from app.registry import call_tool
try:
    r = call_tool("ability.evm_sign_tx", {"seed": "diagy", "to": "0x" + "11" * 20,
                                          "value_wei": 1})
    print("TOOL_OK", r["ok"], "|", str(r["summary"])[:200], "|", str(r.get("warnings"))[:400])
except Exception:
    traceback.print_exc()
try:
    from eth_keys import keys as ek
    pkobj = ek.PrivateKey(bytes.fromhex("11" * 32))
    print("BYTES_OF_PK", bytes(pkobj).hex()[:10])
except Exception:
    traceback.print_exc()

