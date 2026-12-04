#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile, hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e368x"; B=A/"bundle"; VER="verify_e368x_offline.py"
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((Path("/root/.cain-e368x")/"e368x_signing_key.pem").read_bytes(),password=None)
    m=json.loads((d/"E368X_MANIFEST.json").read_text()); m.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and x.name not in {"E368X_MANIFEST.json","E368X_SIGNED_BODY.json","E368X_VERIFICATION_RESULTS.json","E368X_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E368X_OMEGA_SEAL.json"} and "__pycache__" not in x.parts)
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}
    leaves=sorted(sha(x.read_bytes()) for x in files)
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    m["merkle_root"]=leaves[0]; (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n"); m["signature"]=k.sign(canon(m)).hex()
    (d/"E368X_MANIFEST.json").write_text(json.dumps(m,indent=1))
def run(d): return subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
muts=[("verdict",lambda r:r.__setitem__("verdict","EXCEPTION_RECOVERY_PRICE_MAPPED")),
("permanent wrong",lambda r:r["episodes"][0]["policies"]["PERMANENT"].__setitem__("wrong_uses",49)),
("cert blind",lambda r:r["episodes"][1]["policies"]["LEASE_CERT"].__setitem__("wrong_uses",0)),
("lease detection",lambda r:r["episodes"][2]["policies"]["LEASE_32"].__setitem__("detection_use",11)),
("full cost",lambda r:r["episodes"][3]["certifications"]["FULL_COMPLEMENT"].__setitem__("rows",254)),
("H5 verdict",lambda r:r["hypotheses"]["H5_price_of_cheap_audit"].__setitem__("verdict","SUPPORTED")),
("H6 verdict",lambda r:r["hypotheses"]["H6_replication"].__setitem__("verdict","NOT_SUPPORTED")),
("chain",lambda r:r["chain"][0].__setitem__("hash","0"*64)),
("summary cost",lambda r:r["summaries"]["all"]["cert_cost_mean"].__setitem__("BASE_CERT",100.0)),
("r2 in cert",lambda r:r["episodes"][4]["cert_rows"].append(r["episodes"][4]["r2"])),
("replication",lambda r:r.__setitem__("replication_verdict","NOT_SUPPORTED")),
("salt",lambda r:None)]
out=[]
for name,fn in muts:
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)/"b"; shutil.copytree(B,d); rep=json.loads((d/"E368X_RUN_REPORT.json").read_text()); fn(rep)
        (d/"E368X_RUN_REPORT.json").write_text(json.dumps(rep,indent=1))
        if name=="salt":
            s=json.loads((d/"E368X_SALT_REVEALED.json").read_text()); s["primary"]="00"*32; (d/"E368X_SALT_REVEALED.json").write_text(json.dumps(s,indent=1))
        resign(d); rr=run(d); out.append({"mutation":name,"rejected":rr.returncode!=0})
with tempfile.TemporaryDirectory() as td:
    d=Path(td)/"b"; shutil.copytree(B,d); m=json.loads((d/"E368X_MANIFEST.json").read_text()); m["headline"]["verdict"]="X"; (d/"E368X_MANIFEST.json").write_text(json.dumps(m,indent=1)); rr=run(d); out.append({"mutation":"signed headline","rejected":rr.returncode!=0})
res={"schema":"cain42.e368x.tamper.v1","count":len(out),"rejected":sum(x["rejected"] for x in out),"results":out}
(A/"E368X_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1)); print(json.dumps({"rejected":res["rejected"],"count":res["count"],"accepted":[x["mutation"] for x in out if not x["rejected"]]},indent=1)); sys.exit(0 if res["rejected"]==res["count"] else 1)
