#!/usr/bin/env python3
"""Tamper fixtures for the real-workload bundle: every mutation re-signed; the auditor must fail."""
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/real-workload"; B=A/"bundle"
PRIV=Path("/root/.cain-real/real_signing_key.pem"); VER="verify_real_offline.py"; SEED="real"
EX={"REAL_MANIFEST.json","REAL_SIGNED_BODY.json","REAL_VERIFICATION_RESULTS.json","REAL_TAMPER_RESULTS.json","REAL_PUBLIC_CHECK.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","REAL_OMEGA_SEAL.json","REAL_PUBKEY.pem"}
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
    (d/"MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"REAL_MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def fix_mem(d):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    mem=json.loads((d/"REAL_MEMORY.json").read_text()); key=Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}|reader".encode()).digest()); prev=""
    for e in mem["entries"]:
        if e["kind"]=="read": e["value"]["sha256"]="0"*64
        e["prev"]=prev; e["nonce"]=sha(canon({"agent":e["agent"],"kind":e["kind"],"key":e["key"],"value":e["value"]}))[:16]
        body=canon({k:e[k] for k in ("seq","tenant","agent","kind","key","value","prev","nonce","created_at","grants_authority","executable")})
        e["sig"]=key.sign(body).hex(); e["hash"]=sha(e["prev"].encode()+body+bytes.fromhex(e["sig"])); prev=e["hash"]
    (d/"REAL_MEMORY.json").write_text(json.dumps(mem,indent=1))
def run_case(n,tmp):
    d=Path(tmp)/n; shutil.copytree(B,d,ignore=shutil.ignore_patterns("__pycache__"))
    if n=="missing_file": (d/"REAL_LIMITATIONS.md").unlink()
    else:
        if n=="memory_hash": fix_mem(d)
        else:
            p=d/{"row":"REAL_ROWS.json","probe":"REAL_RUN.json"}[n]
            o=json.loads(p.read_text())
            if n=="row": o[0]["sha256"]="f"*64
            else: o["boundary"]["probes"][1]["allowed"]=True
            p.write_text(json.dumps(o,indent=1))
        resign(d,load())
    r=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
    return {"mutation":n,"rejected":r.returncode!=0,"detail":next((l.strip() for l in r.stdout.splitlines() if '"failed"' in l),"")[:160]}
def main():
    names=["row","probe","memory_hash","missing_file"]
    with tempfile.TemporaryDirectory() as tmp: res=[run_case(n,tmp) for n in names]
    out={"schema":"cain42.real_workload.tamper.v1","count":len(res),"rejected":sum(1 for r in res if r["rejected"]),"results":res}
    (A/"REAL_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); shutil.copy2(A/"REAL_TAMPER_RESULTS.json",B/"REAL_TAMPER_RESULTS.json"); shutil.copy2(A/"REAL_TAMPER_RESULTS.json",ROOT/"docs/real-workload/REAL_TAMPER_RESULTS.json")
    print(json.dumps(out,indent=1)); return 0 if out["rejected"]==out["count"] else 1
if __name__=="__main__": sys.exit(main())
