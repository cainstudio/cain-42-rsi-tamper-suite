#!/usr/bin/env python3
"""Tamper suite for BLC-1; every mutation is re-signed with the study key."""
from __future__ import annotations
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
ROOT=Path(__file__).resolve().parents[2]; SRC=ROOT/"artifacts/blc"; B=SRC/"bundle"; KEY=SRC/"keys/blc.pem"
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l=sorted(sha(p.read_bytes()) for p in fs)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def resign(out):
    k=serialization.load_pem_private_key(KEY.read_bytes(),password=None); man=json.loads((out/"MANIFEST.json").read_text())
    fs=sorted(p for p in out.rglob("*") if p.is_file() and p.name not in ("MANIFEST.json","MERKLE_ROOT.txt","VERIFICATION_RESULTS.json","TAMPER_RESULTS.json"))
    man["files"]={str(p.relative_to(out)):sha(p.read_bytes()) for p in fs}; man["merkle_root"]=merkle(fs)
    body={x:man[x] for x in ("schema","study","status","name","created_at","verifier","pubkey_ed25519","files","merkle_root","engine_withheld","external_review","model_calls")}
    man["signature"]=k.sign(canon(body)).hex(); (out/"MANIFEST.json").write_text(json.dumps(man,indent=1,sort_keys=True)); (out/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def patch(p,fn):
    d=json.loads(p.read_text()); fn(d); p.write_text(json.dumps(d,separators=(",",":")) if p.name=="BLC_ROWS.json" else json.dumps(d,indent=1,sort_keys=True))
C={}
def case(n):
    def d(fn): C[n]=fn; return fn
    return d
@case("verdict")
def _(o): patch(o/"BLC_RUN_REPORT.json",lambda d:d.__setitem__("verdict","NOT_SUPPORTED"))
@case("hypothesis")
def _(o): patch(o/"BLC_RUN_REPORT.json",lambda d:d["hypotheses"]["H2_more_contrasts_become_decidable"].__setitem__("supported",False))
@case("cell")
def _(o):
    def f(d):
        k=sorted(d["cells"])[0]; d["cells"][k]["se_blocked"]=d["cells"][k]["se_blocked"]*0.5
    patch(o/"BLC_RUN_REPORT.json",f)
@case("pair")
def _(o):
    def f(d):
        k=sorted(d["pairs"])[0]; d["pairs"][k][0][1]=1-d["pairs"][k][0][1]
    patch(o/"BLC_ROWS.json",f)
@case("salt")
def _(o): patch(o/"BLC_ROWS.json",lambda d:d["design"]["salts"].reverse())
@case("summary")
def _(o): patch(o/"BLC_RUN_REPORT.json",lambda d:d["summary"].__setitem__("flips_to_confirmed",1))
@case("drop")
def _(o): (o/"BLC_PREREGISTRATION.json").unlink()
def main():
    res=[]
    for n,fn in C.items():
        with tempfile.TemporaryDirectory() as t:
            o=Path(t)/"b"; shutil.copytree(B,o); fn(o)
            if n!="drop": resign(o)
            p=subprocess.run([sys.executable,str(o/"verify_blc_offline.py"),str(o)],capture_output=True,text=True)
            res.append({"case":n,"rejected":p.returncode!=0})
    ok=sum(r["rejected"] for r in res)
    (SRC/"BLC_TAMPER_RESULTS.json").write_text(json.dumps({"cases":res,"rejected":ok,"total":len(res)},indent=1))
    print(json.dumps({"rejected":ok,"total":len(res)},indent=1)); return 0 if ok==len(res) else 1
if __name__=="__main__": raise SystemExit(main())
