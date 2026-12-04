#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
ROOT=Path(__file__).resolve().parents[2]; SRC=ROOT/"artifacts/rbl"; B=SRC/"bundle"; KEY=SRC/"keys/rbl.pem"
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l=sorted(sha(p.read_bytes()) for p in fs)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def resign(o):
    k=serialization.load_pem_private_key(KEY.read_bytes(),password=None); man=json.loads((o/"MANIFEST.json").read_text())
    fs=sorted(p for p in o.rglob("*") if p.is_file() and p.name not in ("MANIFEST.json","MERKLE_ROOT.txt","VERIFICATION_RESULTS.json","TAMPER_RESULTS.json"))
    man["files"]={str(p.relative_to(o)):sha(p.read_bytes()) for p in fs}; man["merkle_root"]=merkle(fs)
    body={x:man[x] for x in ("schema","study","status","name","created_at","verifier","pubkey_ed25519","files","merkle_root","engine_withheld","external_review","model_calls")}
    man["signature"]=k.sign(canon(body)).hex(); (o/"MANIFEST.json").write_text(json.dumps(man,indent=1,sort_keys=True)); (o/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def patch(p,fn):
    d=json.loads(p.read_text()); fn(d); p.write_text(json.dumps(d,separators=(",",":")) if p.name=="RBL_ROWS.json" else json.dumps(d,indent=1,sort_keys=True))
C={
 "verdict":lambda o:patch(o/"RBL_RUN_REPORT.json",lambda d:d.__setitem__("verdict","NOT_SUPPORTED")),
 "hypothesis":lambda o:patch(o/"RBL_RUN_REPORT.json",lambda d:d["hypotheses"]["H3_decided_at_5_points"].__setitem__("supported",False)),
 "summary":lambda o:patch(o/"RBL_RUN_REPORT.json",lambda d:d["summary"].__setitem__("mean",0.9)),
 "block":lambda o:patch(o/"RBL_ROWS.json",lambda d:d["blocks"][0].__setitem__("diff",0.9)),
 "count":lambda o:patch(o/"RBL_ROWS.json",lambda d:d["blocks"].pop()),
 "drop":lambda o:(o/"RBL_PREREGISTRATION.json").unlink(),
}
def main():
    res=[]
    for n,fn in C.items():
        with tempfile.TemporaryDirectory() as t:
            o=Path(t)/"b"; shutil.copytree(B,o); fn(o)
            if n!="drop": resign(o)
            p=subprocess.run([sys.executable,str(o/"verify_rbl_offline.py"),str(o)],capture_output=True,text=True)
            res.append({"case":n,"rejected":p.returncode!=0})
    ok=sum(r["rejected"] for r in res); (SRC/"RBL_TAMPER_RESULTS.json").write_text(json.dumps({"cases":res,"rejected":ok,"total":len(res)},indent=1))
    print(json.dumps({"rejected":ok,"total":len(res)})); return 0 if ok==len(res) else 1
if __name__=="__main__": raise SystemExit(main())
