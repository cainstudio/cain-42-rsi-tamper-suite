#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e378q"; B=A/"bundle"; PRIV=Path("/root/.cain-e378q"); W=Path("/tmp/e378q-tamper")
EX={"E378Q_MANIFEST.json","E378Q_SIGNED_BODY.json","E378Q_VERIFICATION_RESULTS.json","E378Q_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E378Q_OMEGA_SEAL.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(paths):
    l=sorted(sha(p.read_bytes()) for p in paths)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((PRIV/"e378q_signing_key.pem").read_bytes(),password=None); man=json.loads((d/"E378Q_MANIFEST.json").read_text()); man.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts and not x.name.endswith(("-wal","-shm")))
    man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}; man["merkle_root"]=merkle(files); (d/"E378Q_SIGNED_BODY.json").write_bytes(canon(man)); man["signature"]=k.sign(canon(man)).hex(); (d/"E378Q_MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def rw(d,n,fn):
    p=d/n; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_e378q_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1:]
def main():
    cases=[]
    def c(n):
        def deco(fn): cases.append((n,fn)); return fn
        return deco
    @c("replay sequences differ")
    def _(d): rw(d,"E378Q_RUN_REPORT.json",lambda o: o["measurements"]["replay"]["sequences"].__setitem__(1,99))
    @c("replay hit removed")
    def _(d): rw(d,"E378Q_RUN_REPORT.json",lambda o: o["measurements"]["replay"]["hit"].__setitem__(1,None))
    @c("control sequences equal")
    def _(d): rw(d,"E378Q_RUN_REPORT.json",lambda o: o["measurements"]["control"]["sequences"].__setitem__(1,o["measurements"]["control"]["sequences"][0]))
    @c("tenant sequence reused")
    def _(d): rw(d,"E378Q_RUN_REPORT.json",lambda o: o["measurements"]["tenant"].__setitem__("sequence",o["measurements"]["replay"]["sequences"][0]))
    @c("index hits zero")
    def _(d): rw(d,"E378Q_RUN_REPORT.json",lambda o: o["index"].__setitem__("hits",0))
    @c("verdict flipped")
    def _(d): rw(d,"E378Q_RUN_REPORT.json",lambda o: o.__setitem__("verdict","NOT_SUPPORTED" if o["verdict"]=="QUORUM_DIGEST_INDEX_SUPPORTED" else "QUORUM_DIGEST_INDEX_SUPPORTED"))
    @c("prereg edited")
    def _(d):
        p=d/"E378Q_PREREGISTRATION.json"; p.write_bytes(p.read_bytes()+b"\n")
    @c("status removed")
    def _(d):
        p=d/"E378Q_PUBLIC_SUMMARY.md"; p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL",""))
    @c("file changed")
    def _(d):
        p=d/"E378Q_FINAL_REPORT.md"; p.write_text(p.read_text()+"\nextra\n")
    out=[]
    for n,fn in cases:
        if W.exists(): shutil.rmtree(W)
        shutil.copytree(B,W); fn(W)
        if n!="file changed": resign(W)
        rc,tail=run(W); out.append({"case":n,"rejected":rc!=0,"tail":tail}); print(n,"REJECTED" if rc!=0 else "ACCEPTED (BAD)",tail)
    ok=all(x["rejected"] for x in out); (A/"E378Q_TAMPER_RESULTS.json").write_text(json.dumps({"count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"all_rejected":ok,"cases":out},indent=1)); print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected"); return 0 if ok else 1
if __name__=="__main__": sys.exit(main())
