import json,shutil,subprocess,sys,tempfile,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e393s"; B=A/"bundle"; VER="verify_e393s_offline.py"
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((Path("/root/.cain-e393s")/"e393s_signing_key.pem").read_bytes(),password=None)
    m=json.loads((d/"E393S_MANIFEST.json").read_text()); m.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and x.name not in {"E393S_MANIFEST.json","E393S_SIGNED_BODY.json","E393S_VERIFICATION_RESULTS.json","E393S_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E393S_OMEGA_SEAL.json"} and "__pycache__" not in x.parts)
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}
    leaves=sorted(sha(x.read_bytes()) for x in files)
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    m["merkle_root"]=leaves[0]; (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n"); m["signature"]=k.sign(canon(m)).hex(); (d/"E393S_MANIFEST.json").write_text(json.dumps(m,indent=1))
def run(d): return subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
muts=[("verdict",lambda r:r.__setitem__("verdict","NOT_SUPPORTED")),
("support pass",lambda r:r["rows"][0].__setitem__("verifier_pass",False)),
("merkle",lambda r:r["rows"][1].__setitem__("merkle_match",False)),
("seal",lambda r:r["rows"][2].__setitem__("seal_verdict","DENIED")),
("falsifier",lambda r:r["doctrine"][0].__setitem__("falsifier","")),
("negative",lambda r:r["negatives"][0].__setitem__("status","UNSEALED")),
("chain",lambda r:r["checkpoint"].__setitem__("count",8))]
out=[]
for name,fn in muts:
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)/"b"; shutil.copytree(B,d); rep=json.loads((d/"E393S_RUN_REPORT.json").read_text()); fn(rep); (d/"E393S_RUN_REPORT.json").write_text(json.dumps(rep,indent=1))
        resign(d); rr=run(d); out.append({"mutation":name,"rejected":rr.returncode!=0})
with tempfile.TemporaryDirectory() as td:
    d=Path(td)/"b"; shutil.copytree(B,d); m=json.loads((d/"E393S_MANIFEST.json").read_text()); m["headline"]["verdict"]="X"; (d/"E393S_MANIFEST.json").write_text(json.dumps(m,indent=1)); rr=run(d); out.append({"mutation":"signed headline","rejected":rr.returncode!=0})
res={"schema":"cain42.e393s.tamper.v1","count":len(out),"rejected":sum(x["rejected"] for x in out),"results":out}; (A/"E393S_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1)); print(json.dumps({"rejected":res["rejected"],"count":res["count"],"accepted":[x["mutation"] for x in out if not x["rejected"]]},indent=1)); sys.exit(0 if res["rejected"]==res["count"] else 1)
