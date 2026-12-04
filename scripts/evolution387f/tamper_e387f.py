#!/usr/bin/env python3
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e387f"; B=A/"bundle"; PRIV=Path("/root/.cain-e387f"); WORK=Path("/tmp/e387f-tamper")
EX={"E387F_MANIFEST.json","E387F_SIGNED_BODY.json","E387F_VERIFICATION_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E387F_OMEGA_SEAL.json","E387F_TAMPER_RESULTS.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(paths):
    leaves=sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    return leaves[0] if leaves else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((PRIV/"e387f_signing_key.pem").read_bytes(),password=None)
    man=json.loads((d/"E387F_MANIFEST.json").read_text()); man.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}; man["merkle_root"]=merkle(files)
    (d/"E387F_SIGNED_BODY.json").write_bytes(canon(man)); man["signature"]=k.sign(canon(man)).hex()
    (d/"E387F_MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def rw(d,name,fn):
    p=d/name; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def mutate(d,name):
    if name=="final_report_verdict":
        p=d/"E387F_FINAL_REPORT.md"; v=json.loads((d/"E387F_RUN_REPORT.json").read_text())["verdict"]; p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**","**Preregistered verdict: NOT_SUPPORTED.**",1))
    elif name=="record_value": rw(d,"E387F_RUN_REPORT.json",lambda o:o["ledger"]["records"][0].__setitem__("value","X"))
    elif name=="record_sig": rw(d,"E387F_RUN_REPORT.json",lambda o:o["ledger"]["records"][0].__setitem__("sig","0"*128))
    elif name=="conflicts": rw(d,"E387F_RUN_REPORT.json",lambda o:o["runs"]["primary"].__setitem__("conflicts",[0]))
    elif name=="scores": rw(d,"E387F_RUN_REPORT.json",lambda o:o["runs"]["primary"]["scores"]["TRUTH"].__setitem__("correct",1))
    elif name=="check_false": rw(d,"E387F_RUN_REPORT.json",lambda o:o["checks"].__setitem__("conflicts_detected",False))
    elif name=="hypothesis_flip": rw(d,"E387F_RUN_REPORT.json",lambda o:(o["hypotheses"]["H3_two_of_three_absorbs"].__setitem__("verdict","NOT_SUPPORTED"),o.__setitem__("verdict","NOT_SUPPORTED")))
    elif name=="model_calls": rw(d,"E387F_RUN_REPORT.json",lambda o:o["resources"].__setitem__("model_calls",1))
    elif name=="acceptance": rw(d,"E387F_ACCEPTANCE_REGISTRY.json",lambda o:o.__setitem__("verdict","NOT_SUPPORTED"))
    elif name=="public_summary":
        p=d/"E387F_PUBLIC_SUMMARY.md"; v=json.loads((d/"E387F_RUN_REPORT.json").read_text())["verdict"]; p.write_text(p.read_text().replace(v,"NOT_SUPPORTED"))
    elif name=="manifest_signature":
        m=json.loads((d/"E387F_MANIFEST.json").read_text()); sig=m["signature"]; m["signature"]=("0" if sig[0]!="0" else "1")+sig[1:]; (d/"E387F_MANIFEST.json").write_text(json.dumps(m))
    elif name=="prereg": rw(d,"E387F_PREREGISTRATION.json",lambda o:o["limits"].append("tampered"))
    elif name=="salt": rw(d,"E387F_SALT_REVEALED.json",lambda o:o["salts"].__setitem__("primary","00"*32))
    else: raise SystemExit(f"unknown {name}")
MUTATIONS=["final_report_verdict","record_value","record_sig","scores","conflicts","check_false","hypothesis_flip","model_calls","acceptance","public_summary","manifest_signature","prereg","salt"]
def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); out=[]
    for name in MUTATIONS:
        d=WORK/name; shutil.copytree(B,d); mutate(d,name)
        if name!="manifest_signature": resign(d)
        r=subprocess.run([sys.executable,"-I",str(d/"verify_e387f_offline.py"),str(d)],capture_output=True,text=True)
        bad=[l for l in (r.stdout+r.stderr).splitlines() if l.startswith("FAIL")]; ok=r.returncode!=0
        out.append({"mutation":name,"rejected":bool(ok),"failures":(bad or ("nonzero exit: "+(r.stderr.strip().splitlines() or ["?"])[-1],))[:4]})
    res={"schema":"cain42.e387f.tamper.v1","evolution":"E386-F","count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"results":out}
    (A/"E387F_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1))
    print(json.dumps({"rejected":res["rejected"],"count":res["count"],"missed":[x["mutation"] for x in out if not x["rejected"]]},indent=1))
    return 0 if res["rejected"]==len(out) else 1
if __name__=="__main__": sys.exit(main())
