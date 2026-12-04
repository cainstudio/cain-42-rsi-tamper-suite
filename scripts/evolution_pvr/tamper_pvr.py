#!/usr/bin/env python3
"""PVR tamper fixtures: re-signed mutations; the auditor must fail on each."""
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/pvr"; B=A/"bundle"; PRIV=Path("/root/.cain-pvr/pvr_signing_key.pem"); VER="verify_pvr_offline.py"; SEED="pvr"
EX={"PVR_MANIFEST.json","PVR_SIGNED_BODY.json","PVR_VERIFICATION_RESULTS.json","PVR_TAMPER_RESULTS.json","PVR_PUBLIC_CHECK.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","PVR_OMEGA_SEAL.json","PVR_PUBKEY.pem"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def load():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(),password=None)
def resign(d,k):
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    m=json.loads((d/"MANIFEST.json").read_text()); m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}; m["merkle_root"]=merkle(fs); m.pop("signature",None); m["signature"]=k.sign(canon(m)).hex()
    (d/"MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"PVR_MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def fix_mem(d):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    mem=json.loads((d/"PVR_MEMORY.json").read_text()); key=Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}|colony".encode()).digest()); prev=""
    for e in mem["entries"]["salt1"]:
        if e["kind"]=="world": e["value"]["q"]=0.0
        e["prev"]=prev; e["nonce"]=sha(canon({"agent":e["agent"],"kind":e["kind"],"key":e["key"],"value":e["value"]}))[:16]
        body=canon({k:e[k] for k in ("seq","tenant","agent","kind","key","value","prev","nonce","created_at","grants_authority","executable")})
        e["sig"]=key.sign(body).hex(); e["hash"]=sha(e["prev"].encode()+body+bytes.fromhex(e["sig"])); prev=e["hash"]
    (d/"PVR_MEMORY.json").write_text(json.dumps(mem,indent=1))
MUT={"verdict":("PVR_RUN_REPORT.json",lambda o:o.update({"verdict":"NOT_SUPPORTED" if o["verdict"]!="NOT_SUPPORTED" else "VALUE_OF_INFORMATION_GATE_SUPPORTED"})),
 "h1":("PVR_RUN_REPORT.json",lambda o:o["hypotheses"]["H1_q_cancels_in_the_ranking"].update({"verdict":"NOT_SUPPORTED"})),
 "measure":("PVR_RUN_REPORT.json",lambda o:o["measurements"]["salt1"]["1.0"]["BUDGET_Q1"].update({"total":0.0})),
 "salt":("SALTS.json",lambda o:o.update({"salt1":"0"*64}))}
def run_case(n,tmp):
    d=Path(tmp)/n; shutil.copytree(B,d,ignore=shutil.ignore_patterns("__pycache__"))
    if n=="missing_file": (d/"PVR_LIMITATIONS.md").unlink()
    else:
        if n=="memory_q": fix_mem(d)
        else:
            f,fn=MUT[n]; o=json.loads((d/f).read_text()); fn(o); (d/f).write_text(json.dumps(o,indent=1))
        resign(d,load())
    p=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
    return {"mutation":n,"rejected":p.returncode!=0,"detail":next((l.strip() for l in p.stdout.splitlines() if '"failed"' in l),"")[:160]}
def main():
    names=list(MUT)+["memory_q","missing_file"]
    with tempfile.TemporaryDirectory() as tmp: res=[run_case(n,tmp) for n in names]
    out={"schema":"cain42.pvr.tamper.v1","count":len(res),"rejected":sum(1 for r in res if r["rejected"]),"results":res}
    (A/"PVR_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); shutil.copy2(A/"PVR_TAMPER_RESULTS.json",B/"PVR_TAMPER_RESULTS.json"); shutil.copy2(A/"PVR_TAMPER_RESULTS.json",ROOT/"docs/evolution-pvr/PVR_TAMPER_RESULTS.json")
    print(json.dumps(out,indent=1)); return 0 if out["rejected"]==out["count"] else 1
if __name__=="__main__": sys.exit(main())
