#!/usr/bin/env python3
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e450m"; B=A/"bundle"; PRIV=Path("/root/.cain-e450m")
WORK=Path("/tmp/sel1-tamper")
EX={"SEL1_MANIFEST.json","SEL1_SIGNED_BODY.json","SEL1_VERIFICATION_RESULTS.json","MANIFEST.json",
    "MERKLE_ROOT.txt","PUBLICATION.json","SEL1_OMEGA_SEAL.json","SEL1_TAMPER_RESULTS.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(paths):
    lv=sorted(sha(p.read_bytes()) for p in paths)
    while len(lv)>1:
        if len(lv)%2: lv.append(lv[-1])
        lv=[sha((lv[i]+lv[i+1]).encode()) for i in range(0,len(lv),2)]
    return lv[0] if lv else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((PRIV/"e450m_signing_key.pem").read_bytes(),password=None)
    man=json.loads((d/"SEL1_MANIFEST.json").read_text()); man.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}; man["merkle_root"]=merkle(files)
    (d/"SEL1_SIGNED_BODY.json").write_bytes(canon(man)); man["signature"]=k.sign(canon(man)).hex()
    (d/"SEL1_MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MANIFEST.json").write_text(json.dumps(man,indent=1))
    (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def rw(d,n,fn):
    p=d/n; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
MUT=["replication_rc","gap","law_violations","law_statement","cited_merkle","row_hash","headline","model_calls"]
def apply(d,n):
    if n=="replication_rc":
        rw(d,"SEL1_RECORD.json",lambda o: o["rows"][0]["row"]["replication"].update(returncode=1))
    elif n=="gap":
        rw(d,"SEL1_RECORD.json",lambda o: o["rows"][0]["row"].update(gap_primary=9.0))
    elif n=="law_violations":
        rw(d,"SEL1_RECORD.json",lambda o: o["law"].update(violations=1))
    elif n=="law_statement":
        rw(d,"SEL1_RECORD.json",lambda o: o["law"].update(statement="all rule changes helped"))
    elif n=="cited_merkle":
        rw(d,"SEL1_RECORD.json",lambda o: o["rows"][0]["row"]["replication"].update(merkle_root="0"*64))
    elif n=="row_hash":
        rw(d,"SEL1_RECORD.json",lambda o: o["rows"][2].update(hash="0"*64))
    elif n=="headline":
        rw(d,"SEL1_MANIFEST.json",lambda o: o["headline"].update(violations=3))
    elif n=="model_calls":
        rw(d,"SEL1_RECORD.json",lambda o: o.update(model_calls=1))
    else: raise ValueError(n)
def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); rows=[]
    for n in MUT:
        d=WORK/n; shutil.copytree(B,d); apply(d,n); resign(d)
        rv=subprocess.run([sys.executable,"-I",str(d/"verify_sel1_offline.py"),str(d)],capture_output=True,text=True)
        failed=[l for l in rv.stdout.splitlines() if l.startswith("FAIL")]
        rows.append({"mutation":n,"rejected":rv.returncode!=0,"failed":[l.split()[1] for l in failed][:3]})
        print(f'{"REJECTED" if rv.returncode else "ACCEPTED"}  {n}  {rows[-1]["failed"]}')
    out={"schema":"cain42.sel1.tamper.v1","count":len(rows),"rejected":sum(1 for r in rows if r["rejected"]),
         "rows":rows,"all_rejected":all(r["rejected"] for r in rows)}
    (A/"SEL1_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1))
    print(json.dumps({"rejected":out["rejected"],"count":out["count"]}))
    return 0 if out["all_rejected"] else 1
if __name__=="__main__": raise SystemExit(main())
