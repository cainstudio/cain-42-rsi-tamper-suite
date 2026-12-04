#!/usr/bin/env python3
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[2]; A=R/"artifacts/fdc"; VER=A/"verify_fdc_offline.py"; PRIV=Path("/root/.cain-fdc/fdc_signing_key.pem")
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(files):
    l=sorted(sha(p.read_bytes()) for p in files)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def reseal(root):
    from cryptography.hazmat.primitives import serialization
    man=json.loads((root/"FDC_MANIFEST.json").read_text()); files=[root/n for n in man["files"]]
    man["files"]={n:sha((root/n).read_bytes()) for n in man["files"]}; man["merkle_root"]=merkle(files)
    k=serialization.load_pem_private_key(PRIV.read_bytes(),password=None); man["signature"]=k.sign(canon(man)).hex()
    (root/"FDC_MANIFEST.json").write_text(json.dumps(man,indent=1)); (root/"MANIFEST.json").write_text(json.dumps(man,indent=1)); (root/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def load(r,n): return json.loads((r/n).read_text())
def store(r,n,o): (r/n).write_text(json.dumps(o,indent=1))
def main():
    tmp=Path(tempfile.mkdtemp(prefix="fdc-tamper-")); clean=tmp/"clean"; shutil.copytree(A/"bundle",clean); cases=[]
    def case(name,fn,res=True):
        w=tmp/name; shutil.copytree(clean,w); fn(w)
        if res: reseal(w)
        p=subprocess.run([sys.executable,str(VER),str(w)],capture_output=True,text=True,timeout=900)
        cases.append({"name":name,"rejected":p.returncode!=0,"detail":(p.stdout or p.stderr).strip().splitlines()[-1][:140]})
        shutil.rmtree(w,ignore_errors=True)
    def mut(fn):
        def f(w):
            c=load(w,"FDC_CERTIFICATE.json"); fn(c); store(w,"FDC_CERTIFICATE.json",c)
        return f
    case("verdict",mut(lambda c:c.__setitem__("counts",dict(c["counts"],all_valid=False))))
    case("scope_root",mut(lambda c:c.__setitem__("scope_root","0"*64)))
    case("negatives",mut(lambda c:c.__setitem__("negatives",[])))
    case("member_verdict",mut(lambda c:c["members"][1].__setitem__("verdict","SUPPORTED")))
    case("member_merkle",mut(lambda c:c["members"][0].__setitem__("merkle_root","0"*64)))
    case("count",mut(lambda c:c["counts"].__setitem__("members",4)))
    case("scope_member",lambda w:(lambda s:(s["members"][1].__setitem__("verdict","SUPPORTED"),store(w,"FDC_SCOPE.json",s)))(load(w,"FDC_SCOPE.json")))
    case("missing_cited",lambda w:shutil.rmtree(w/"cited"/"rbc-robust-conformal-2026-11-29"),False)
    case("manifest_sig",lambda w:(lambda m:(m.__setitem__("signature","0"*128),(w/"FDC_MANIFEST.json").write_text(json.dumps(m,indent=1))))(load(w,"FDC_MANIFEST.json")),False)
    out={"schema":"cain42.fdc.tamper.v1","count":len(cases),"rejected":sum(1 for c in cases if c["rejected"]),"cases":cases}
    (A/"FDC_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1))
    print(json.dumps({"count":out["count"],"rejected":out["rejected"]},indent=1))
    for c in cases:
        if not c["rejected"]: print("NOT REJECTED:",c["name"])
    shutil.rmtree(tmp,ignore_errors=True)
    return 0 if out["rejected"]==out["count"] else 1
if __name__=="__main__": sys.exit(main())
