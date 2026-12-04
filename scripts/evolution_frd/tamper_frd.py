#!/usr/bin/env python3
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/frd/bundle"; KEY=ROOT/"artifacts/frd/keys/frd.pem"
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l=sorted(sha(p.read_bytes()) for p in fs)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def resign(d):
    k=serialization.load_pem_private_key(KEY.read_bytes(),password=None); m=json.loads((d/"MANIFEST.json").read_text())
    fs=sorted(p for p in d.rglob("*") if p.is_file() and p.name not in ("MANIFEST.json","MERKLE_ROOT.txt","VERIFICATION_RESULTS.json","TAMPER_RESULTS.json"))
    m["files"]={str(p.relative_to(d)):sha(p.read_bytes()) for p in fs}; m["merkle_root"]=merkle(fs)
    m["signature"]=k.sign(canon({a:b for a,b in m.items() if a!="signature"})).hex()
    (d/"MANIFEST.json").write_text(json.dumps(m,indent=1,sort_keys=True)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def run(d):
    p=subprocess.run([sys.executable,str(d/"verify_frd_offline.py"),str(d)],capture_output=True,text=True)
    try: body=json.loads(p.stdout)
    except Exception: body={"failed":["NO_JSON"]}
    body["exit"]=p.returncode; return body
def main():
    cases=[]
    def case(name,mut,expect,resign_it=True):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)/"b"; shutil.copytree(B,d); mut(d)
            if resign_it: resign(d)
            r=run(d); cases.append({"case":name,"expected":expect,"failed":r.get("failed"),"ok":r.get("exit")!=0 and any(expect in x for x in (r.get("failed") or []))})
    def load(d,n): return json.loads((d/n).read_text())
    def dump(d,n,o): (d/n).write_text(json.dumps(o,indent=1,sort_keys=True))
    def m_row(d):
        x=load(d,"FRD_RUN_REPORT.json"); x["rows"][0]["verdict"]="POSITIVE"; dump(d,"FRD_RUN_REPORT.json",x)
    def m_counts(d):
        x=load(d,"FRD_RUN_REPORT.json"); x["counts"]["POSITIVE"]=2; dump(d,"FRD_RUN_REPORT.json",x)
    def m_plateau(d):
        x=load(d,"FRD_RUN_REPORT.json"); x["plateau"]["measured_capability_gain_beyond_CSP2"]=True; dump(d,"FRD_RUN_REPORT.json",x)
    def m_root(d):
        x=load(d,"SEALS.json"); k=sorted(x["seals"])[0]; x["seals"][k]["merkle_root"]="0"*64; dump(d,"SEALS.json",x)
    def m_verdict(d):
        x=load(d,"FRD_RUN_REPORT.json"); x["verdict"]="NOT_VERIFIED"; dump(d,"FRD_RUN_REPORT.json",x)
    def m_hash(d):
        x=load(d,"MANIFEST.json"); k=sorted(x["files"])[0]; x["files"][k]="0"*64; dump(d,"MANIFEST.json",x)
    def m_sig(d):
        x=load(d,"MANIFEST.json"); s=x["signature"]; x["signature"]=("0" if s[0]!="0" else "1")+s[1:]; dump(d,"MANIFEST.json",x)
    case("row",m_row,"every row matches"); case("counts",m_counts,"counts"); case("plateau",m_plateau,"plateau statement")
    case("seal-root",m_root,"every row matches"); case("verdict",m_verdict,"verdict")
    case("manifest-hash",m_hash,"file hashes",False); case("signature",m_sig,"manifest signature",False)
    ok=sum(1 for c in cases if c["ok"])
    doc={"schema":"cain42.frd1.tamper.v1","study":"FRD-1","cases":cases,"passed":ok,"total":len(cases),"all_rejected":ok==len(cases)}
    (ROOT/"artifacts/frd/FRD_TAMPER_RESULTS.json").write_text(json.dumps(doc,indent=1)); (B/"TAMPER_RESULTS.json").write_text(json.dumps(doc,indent=1))
    print(json.dumps(doc,indent=1)); return 0 if doc["all_rejected"] else 1
if __name__=="__main__": raise SystemExit(main())
