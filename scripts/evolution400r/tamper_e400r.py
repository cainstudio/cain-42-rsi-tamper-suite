#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[2]; A=R/"artifacts/e400r"; B=A/"bundle"; P=Path("/root/.cain-e400r"); W=Path("/tmp/e400r-tamper")
EX={"E400R_MANIFEST.json","E400R_SIGNED_BODY.json","E400R_VERIFICATION_RESULTS.json","E400R_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E400R_OMEGA_SEAL.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((P/"e400r_signing_key.pem").read_bytes(),password=None); m=json.loads((d/"E400R_MANIFEST.json").read_text()); m.pop("signature",None)
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts and not x.name.endswith(("-wal","-shm")))
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}; m["merkle_root"]=merkle(fs); (d/"E400R_SIGNED_BODY.json").write_bytes(canon(m)); m["signature"]=k.sign(canon(m)).hex(); (d/"E400R_MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def rw(d,n,fn):
    p=d/n; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_e400r_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1:]
def main():
    cs=[]
    def c(n):
        def de(fn): cs.append((n,fn)); return fn
        return de
    @c("entry value altered")
    def _(d): rw(d,"EXPORT.json",lambda o: o["entries"][0].__setitem__("value","TAMPERED"))
    @c("proof path altered")
    def _(d): rw(d,"EXPORT.json",lambda o: o["proofs"]["1"][0].__setitem__(1,"0"*64))
    @c("header root changed")
    def _(d): rw(d,"EXPORT.json",lambda o: o["headers"][1].__setitem__("root","0"*64))
    @c("header receipt changed")
    def _(d): rw(d,"EXPORT.json",lambda o: o["headers"][1]["receipt"].__setitem__("digest","3"*64))
    @c("prereg edited")
    def _(d):
        p=d/"E400R_PREREGISTRATION.json"; p.write_bytes(p.read_bytes()+b"\n")
    @c("file changed")
    def _(d):
        p=d/"E400R_FINAL_REPORT.md"; p.write_text(p.read_text()+"\nextra\n")
    out=[]
    for n,fn in cs:
        if W.exists(): shutil.rmtree(W)
        shutil.copytree(B,W); fn(W)
        if n!="file changed": resign(W)
        rc,t=run(W); out.append({"case":n,"rejected":rc!=0,"tail":t}); print(n,"REJECTED" if rc!=0 else "ACCEPTED (BAD)",t)
    ok=all(x["rejected"] for x in out); (A/"E400R_TAMPER_RESULTS.json").write_text(json.dumps({"count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"all_rejected":ok,"cases":out},indent=1)); print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected"); return 0 if ok else 1
if __name__=="__main__": sys.exit(main())
