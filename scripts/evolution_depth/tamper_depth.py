#!/usr/bin/env python3
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/rsi_depth/bundle"; KEY=ROOT/"artifacts/rsi_depth/keys/rsi_depth.pem"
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
    p=subprocess.run([sys.executable,str(d/"verify_depth_offline.py"),str(d)],capture_output=True,text=True)
    try: body=json.loads(p.stdout)
    except Exception: body={"failed":["NO_JSON"]}
    body["exit"]=p.returncode; return body
def main():
    cases=[]
    def case(name,mut,expect,resign_=True):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)/"b"; shutil.copytree(B,d); mut(d)
            if resign_: resign(d)
            r=run(d); cases.append({"case":name,"expected":expect,"failed":r.get("failed"),"ok":r.get("exit")!=0 and any(expect in x for x in (r.get("failed") or []))})
    L=lambda d,n: json.loads((d/n).read_text()); D=lambda d,n,o:(d/n).write_text(json.dumps(o,indent=1,sort_keys=True))
    def m_pre(d): x=L(d,"DEPTH_PREREGISTRATION.json"); x["design"]["levels"]=50; D(d,"DEPTH_PREREGISTRATION.json",x)
    def m_salt(d): x=L(d,"DEPTH_ROWS.json"); x["design"]["salts"][0]="0"*32; D(d,"DEPTH_ROWS.json",x)
    def m_hyp(d):
        x=L(d,"DEPTH_RUN_REPORT.json"); k="H5_depth_does_not_beat_flat"; x["hypotheses"][k]["supported"]=not x["hypotheses"][k]["supported"]; D(d,"DEPTH_RUN_REPORT.json",x)
    def m_verdict(d): x=L(d,"DEPTH_RUN_REPORT.json"); x["verdict"]="NOT_SUPPORTED"; D(d,"DEPTH_RUN_REPORT.json",x)
    def m_primary(d): x=L(d,"DEPTH_RUN_REPORT.json"); x["primary_claim_supported"]=False; D(d,"DEPTH_RUN_REPORT.json",x)
    def m_dstar(d): x=L(d,"DEPTH_RUN_REPORT.json"); x["results"][x["design"]["salts"][0]]["d_star"]=100; D(d,"DEPTH_RUN_REPORT.json",x)
    def m_saltfile(d): x=L(d,"SALTS.revealed.json"); x["salts"][0]="0"*32; D(d,"SALTS.revealed.json",x)
    def m_hash(d): x=L(d,"MANIFEST.json"); k=sorted(x["files"])[0]; x["files"][k]="0"*64; D(d,"MANIFEST.json",x)
    def m_sig(d): x=L(d,"MANIFEST.json"); s=x["signature"]; x["signature"]=("0" if s[0]!="0" else "1")+s[1:]; D(d,"MANIFEST.json",x)
    case("prereg",m_pre,"prereg hash"); case("rows-salt",m_salt,"salts used"); case("hypothesis",m_hyp,"every hypothesis recomputes")
    case("verdict",m_verdict,"verdict"); case("primary",m_primary,"primary claim"); case("d-star",m_dstar,"d_star" if False else "every hypothesis recomputes")
    case("salt",m_saltfile,"salt commitment"); case("manifest-hash",m_hash,"file hashes",False); case("signature",m_sig,"manifest signature",False)
    ok=sum(1 for c in cases if c["ok"]); doc={"schema":"cain42.depth.tamper.v1","study":"RSI-DEPTH","cases":cases,"passed":ok,"total":len(cases),"all_rejected":ok==len(cases)}
    (ROOT/"artifacts/rsi_depth/DEPTH_TAMPER_RESULTS.json").write_text(json.dumps(doc,indent=1)); (B/"TAMPER_RESULTS.json").write_text(json.dumps(doc,indent=1))
    print(json.dumps({"passed":ok,"total":len(cases),"all":doc["all_rejected"]},indent=1)); return 0 if doc["all_rejected"] else 1
if __name__=="__main__": raise SystemExit(main())
