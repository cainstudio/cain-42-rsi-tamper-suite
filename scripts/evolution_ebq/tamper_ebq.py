#!/usr/bin/env python3
"""EBQ tamper fixtures: re-signed mutations; the auditor must fail on each."""
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/ebq"; B=A/"bundle"; PRIV=Path("/root/.cain-ebq/ebq_signing_key.pem"); VER="verify_ebq_offline.py"; SEED="ebq"
EX={"EBQ_MANIFEST.json","EBQ_SIGNED_BODY.json","EBQ_VERIFICATION_RESULTS.json","EBQ_TAMPER_RESULTS.json","EBQ_PUBLIC_CHECK.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","EBQ_OMEGA_SEAL.json","EBQ_PUBKEY.pem"}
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
    (d/"MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"EBQ_MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def rd(p): return json.loads(p.read_text())
def wr(p,o): p.write_text(json.dumps(o,indent=1))
def fix_mem(d):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    mem=rd(d/"EBQ_MEMORY.json"); key=Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}|queue".encode()).digest()); prev=""
    for e in mem["entries"]["salt1"]:
        if e["kind"]=="dequeue": e["value"]["declared"]=1
        e["prev"]=prev; e["nonce"]=sha(canon({"agent":e["agent"],"kind":e["kind"],"key":e["key"],"value":e["value"]}))[:16]
        body=canon({k:e[k] for k in ("seq","tenant","agent","kind","key","value","prev","nonce","created_at","grants_authority","executable")})
        e["sig"]=key.sign(body).hex(); e["hash"]=sha(e["prev"].encode()+body+bytes.fromhex(e["sig"])); prev=e["hash"]
    wr(d/"EBQ_MEMORY.json",mem)
MUT={"verdict":("EBQ_RUN_REPORT.json",lambda o:o.update({"verdict":"NOT_SUPPORTED" if o["verdict"]!="NOT_SUPPORTED" else "EXPERIMENT_QUEUE_GOVERNANCE_SUPPORTED"})),
 "h1":("EBQ_RUN_REPORT.json",lambda o:o["hypotheses"]["H1_declared_value_is_captured"].update({"verdict":"NOT_SUPPORTED"})),
 "measure":("EBQ_RUN_REPORT.json",lambda o:o["measurements"]["salt1"]["DECLARED"].update({"a0_share":0.1})),
 "salt":("SALTS.json",lambda o:o.update({"salt1":"0"*64}))}
def run_case(n,tmp):
    d=Path(tmp)/n; shutil.copytree(B,d,ignore=shutil.ignore_patterns("__pycache__"))
    if n=="missing_file": (d/"EBQ_LIMITATIONS.md").unlink()
    else:
        if n=="memory_declaration": fix_mem(d)
        else:
            f,fn=MUT[n]; o=rd(d/f); fn(o); wr(d/f,o)
        resign(d,load())
    p=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
    return {"mutation":n,"rejected":p.returncode!=0,"detail":next((l.strip() for l in p.stdout.splitlines() if '"failed"' in l),"")[:160]}
def main():
    names=list(MUT)+["memory_declaration","missing_file"]
    with tempfile.TemporaryDirectory() as tmp: res=[run_case(n,tmp) for n in names]
    out={"schema":"cain42.ebq.tamper.v1","count":len(res),"rejected":sum(1 for r in res if r["rejected"]),"results":res}
    (A/"EBQ_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); shutil.copy2(A/"EBQ_TAMPER_RESULTS.json",B/"EBQ_TAMPER_RESULTS.json"); shutil.copy2(A/"EBQ_TAMPER_RESULTS.json",ROOT/"docs/evolution-ebq/EBQ_TAMPER_RESULTS.json")
    print(json.dumps(out,indent=1)); return 0 if out["rejected"]==out["count"] else 1
if __name__=="__main__": sys.exit(main())
