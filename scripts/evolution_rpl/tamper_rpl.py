#!/usr/bin/env python3
"""RPL tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT/"artifacts/rpl"; B = A/"bundle"
PRIV = Path("/root/.cain-rpl/rpl_signing_key.pem"); VER = "verify_rpl_offline.py"; SEED = "rpl"
EX = {"RPL_MANIFEST.json","RPL_SIGNED_BODY.json","RPL_VERIFICATION_RESULTS.json","RPL_TAMPER_RESULTS.json",
      "RPL_PUBLIC_CHECK.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","RPL_OMEGA_SEAL.json","RPL_PUBKEY.pem"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def load_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
def resign(d,k):
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man=json.loads((d/"MANIFEST.json").read_text()); man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}
    man["merkle_root"]=merkle(fs); man.pop("signature",None); man["signature"]=k.sign(canon(man)).hex()
    (d/"MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"RPL_MANIFEST.json").write_text(json.dumps(man,indent=1))
    (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def rd(p): return json.loads(p.read_text())
def wr(p,o): p.write_text(json.dumps(o,indent=1))
def fix_recipe(d):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    mem=rd(d/"RPL_MEMORY.json"); key=Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}|author".encode()).digest())
    es=mem["entries"]["salt1"]; prev=""
    for e in es:
        if e["kind"]=="recipe" and e["key"]=="0" and "tie" in e["value"]: e["value"]["tie"]=1-e["value"]["tie"]
        e["prev"]=prev
        e["nonce"]=sha(canon({"agent":e["agent"],"kind":e["kind"],"key":e["key"],"value":e["value"]}))[:16]
        body=canon({k:e[k] for k in ("seq","tenant","agent","kind","key","value","prev","nonce","created_at","grants_authority","executable")})
        if e["agent"]=="author": e["sig"]=key.sign(body).hex()
        e["hash"]=sha(e["prev"].encode()+body+bytes.fromhex(e["sig"])); prev=e["hash"]
    wr(d/"RPL_MEMORY.json",mem)
MUT={
 "verdict":("RPL_RUN_REPORT.json", lambda o:o.update({"verdict":"REPRODUCTION_GATE_SUPPORTED" if o["verdict"]!="REPRODUCTION_GATE_SUPPORTED" else "NOT_SUPPORTED"})),
 "h2":("RPL_RUN_REPORT.json", lambda o:o["hypotheses"]["H2_independent_rerun_rejects_unreproduced_promotions"].update({"verdict":"SUPPORTED"})),
 "measure":("RPL_RUN_REPORT.json", lambda o:o["measurements"]["salt1"]["RECIPE"].update({"true_retention":0.9})),
 "salt":("SALTS.json", lambda o:o.update({"salt1":"0"*64})),
 "row":("RPL_ROWS.json", lambda o:o[0]["arms"]["TRUST"].update({"promote":not o[0]["arms"]["TRUST"]["promote"]})),
 "row_verified":("RPL_ROWS.json", lambda o:o[3]["arms"]["COMPLETE"].update({"verified":round(o[3]["arms"]["COMPLETE"]["verified"]+0.1,6)})),
 "row_complete":("RPL_ROWS.json", lambda o:o[5]["arms"]["AUDIT"].update({"complete":not o[5]["arms"]["AUDIT"]["complete"]})),
}
def run_case(n,tmp):
    d=Path(tmp)/n; shutil.copytree(B,d,ignore=shutil.ignore_patterns("__pycache__"))
    if n=="missing_file": (d/"RPL_LIMITATIONS.md").unlink()
    else:
        if n=="memory_recipe": fix_recipe(d)
        else:
            f,fn=MUT[n]; o=rd(d/f); fn(o); wr(d/f,o)
        resign(d,load_key())
    p=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
    return {"mutation":n,"rejected":p.returncode!=0,"detail":next((l.strip() for l in p.stdout.splitlines() if '"failed"' in l),"")[:160]}
def main():
    names=list(MUT)+["memory_recipe","missing_file"]
    with tempfile.TemporaryDirectory() as tmp: res=[run_case(n,tmp) for n in names]
    out={"schema":"cain42.rpl.tamper.v1","count":len(res),"rejected":sum(1 for r in res if r["rejected"]),"results":res}
    (A/"RPL_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1))
    shutil.copy2(A/"RPL_TAMPER_RESULTS.json",B/"RPL_TAMPER_RESULTS.json")
    shutil.copy2(A/"RPL_TAMPER_RESULTS.json",ROOT/"docs/evolution-rpl/RPL_TAMPER_RESULTS.json")
    print(json.dumps(out,indent=1)); return 0 if out["rejected"]==out["count"] else 1
if __name__=="__main__": sys.exit(main())
