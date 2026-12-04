#!/usr/bin/env python3
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
R = Path(__file__).resolve().parents[2]; A = R / "artifacts/e422m"; B = A / "bundle"; P = Path("/root/.cain-e422m"); W = Path("/tmp/e422m-tamper")
EX = {"E422M_MANIFEST.json","E422M_SIGNED_BODY.json","E422M_VERIFICATION_RESULTS.json","E422M_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E422M_OMEGA_SEAL.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((P/"e422m_signing_key.pem").read_bytes(),password=None)
    m=json.loads((d/"E422M_MANIFEST.json").read_text()); m.pop("signature",None)
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts and not x.name.endswith(("-wal","-shm")))
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}; m["merkle_root"]=merkle(fs)
    (d/"E422M_SIGNED_BODY.json").write_bytes(canon(m)); m["signature"]=k.sign(canon(m)).hex()
    (d/"E422M_MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def rw(d,n,fn): p=d/n; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def main():
    cases=[]
    def c(n):
        def de(fn): cases.append((n,fn)); return fn
        return de
    @c("shared pick altered")
    def _(d): rw(d,"E422M_RUN_REPORT.json",lambda o:o["raw"]["salt1"]["campaigns"]["shared"][0].__setitem__("pick",1))
    @c("isolated coverage altered")
    def _(d): rw(d,"E422M_RUN_REPORT.json",lambda o:o["raw"]["salt1"]["campaigns"]["isolated"][0].__setitem__("coverage",240))
    @c("shared sealed altered")
    def _(d): rw(d,"E422M_RUN_REPORT.json",lambda o:o["raw"]["salt1"]["campaigns"]["shared"][0].__setitem__("sealed",0.99))
    @c("H2 verdict flipped")
    def _(d): rw(d,"E422M_RUN_REPORT.json",lambda o:o["hypotheses"]["H2_needle_primary"].__setitem__("verdict","NOT_SUPPORTED"))
    @c("memory score altered")
    def _(d):
        p=d/"E422M_MEMORY.jsonl"; ls=p.read_text().splitlines(); e=json.loads(ls[0]); e["value"]["score"]=0.99; ls[0]=json.dumps(e,sort_keys=True); p.write_text("\n".join(ls)+"\n")
    @c("memory entry deleted")
    def _(d):
        p=d/"E422M_MEMORY.jsonl"; ls=p.read_text().splitlines(); p.write_text("\n".join(ls[1:])+"\n")
    @c("claim candidate changed")
    def _(d):
        p=d/"E422M_MEMORY.jsonl"; ls=[json.loads(x) for x in p.read_text().splitlines()]
        for e in ls:
            if e["kind"]=="claim": e["value"]["candidate"]=1; e["key"]="1"
        p.write_text("\n".join(json.dumps(e,sort_keys=True) for e in ls)+"\n")
    @c("verdict flipped")
    def _(d): rw(d,"E422M_RUN_REPORT.json",lambda o:o.__setitem__("verdict","NOT_SUPPORTED"))
    @c("preregistration edited")
    def _(d):
        p=d/"E422M_PREREGISTRATION.json"; p.write_bytes(p.read_bytes()+b"\n")
    @c("acceptance flipped")
    def _(d): rw(d,"E422M_ACCEPTANCE_REGISTRY.json",lambda o:o.__setitem__("all_pass",False))
    @c("unlisted extra file")
    def _(d): (d/"EXTRA_EVIDENCE.md").write_text("unlisted\n")
    out=[]
    for n,fn in cases:
        if W.exists(): shutil.rmtree(W)
        shutil.copytree(B,W); fn(W)
        if n!="unlisted extra file": resign(W)
        r=subprocess.run([sys.executable,"-I",str(W/"verify_e422m_offline.py"),str(W)],capture_output=True,text=True)
        tail=(r.stdout+r.stderr).strip().splitlines()[-1:]
        out.append({"case":n,"rejected":r.returncode!=0,"tail":tail})
        print(n,"REJECTED" if r.returncode!=0 else "ACCEPTED (BAD)",tail)
    ok=all(x["rejected"] for x in out)
    (A/"E422M_TAMPER_RESULTS.json").write_text(json.dumps({"count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"all_rejected":ok,"cases":out},indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1
if __name__=="__main__": sys.exit(main())
