import json,shutil,subprocess,sys,tempfile,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e372n"; B=A/"bundle"; VER="verify_e372n_offline.py"
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((Path("/root/.cain-e372n")/"e372n_signing_key.pem").read_bytes(),password=None)
    m=json.loads((d/"E372N_MANIFEST.json").read_text()); m.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and x.name not in {"E372N_MANIFEST.json","E372N_SIGNED_BODY.json","E372N_VERIFICATION_RESULTS.json","E372N_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E372N_OMEGA_SEAL.json"} and "__pycache__" not in x.parts)
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}
    leaves=sorted(sha(x.read_bytes()) for x in files)
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    m["merkle_root"]=leaves[0]; (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n"); m["signature"]=k.sign(canon(m)).hex(); (d/"E372N_MANIFEST.json").write_text(json.dumps(m,indent=1))
def run(d): return subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
muts=[("verdict",lambda r:r.__setitem__("verdict","NOT_SUPPORTED")),
("tol",lambda r:r["episodes"][0]["policies"]["TOL1@0.0"].__setitem__("wrong_uses",49)),
("single noise",lambda r:r["episodes"][1]["policies"]["SINGLE@0.01"].__setitem__("false_revocations",0)),
("R3 final",lambda r:r["episodes"][2]["policies"]["R3@0.01"].__setitem__("final_correct",False)),
("SEL cost",lambda r:r["episodes"][3]["policies"]["SEL@0.05"].__setitem__("labels",99999)),
("H2",lambda r:r["hypotheses"]["H2_single_noise_false_revocations"].__setitem__("verdict","NOT_SUPPORTED")),
("H6",lambda r:r["hypotheses"]["H6_replication"].__setitem__("verdict","NOT_SUPPORTED")),
("chain",lambda r:r["chain"][0].__setitem__("hash","0"*64)),
("summary tol",lambda r:r["summaries"]["all"]["cells"]["TOL1@0.0"].__setitem__("final_correct",48)),
("E change",lambda r:r["episodes"][4].__setitem__("E",[])),
("replication",lambda r:r.__setitem__("replication_verdict","NOT_SUPPORTED")),
("salt",lambda r:None)]
out=[]
for name,fn in muts:
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)/"b"; shutil.copytree(B,d); rep=json.loads((d/"E372N_RUN_REPORT.json").read_text()); fn(rep); (d/"E372N_RUN_REPORT.json").write_text(json.dumps(rep,indent=1))
        if name=="salt":
            s=json.loads((d/"E372N_SALT_REVEALED.json").read_text()); s["primary"]="00"*32; (d/"E372N_SALT_REVEALED.json").write_text(json.dumps(s,indent=1))
        resign(d); rr=run(d); out.append({"mutation":name,"rejected":rr.returncode!=0})
with tempfile.TemporaryDirectory() as td:
    d=Path(td)/"b"; shutil.copytree(B,d); m=json.loads((d/"E372N_MANIFEST.json").read_text()); m["headline"]["verdict"]="X"; (d/"E372N_MANIFEST.json").write_text(json.dumps(m,indent=1)); rr=run(d); out.append({"mutation":"signed headline","rejected":rr.returncode!=0})
res={"schema":"cain42.e372n.tamper.v1","count":len(out),"rejected":sum(x["rejected"] for x in out),"results":out}; (A/"E372N_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1)); print(json.dumps({"rejected":res["rejected"],"count":res["count"],"accepted":[x["mutation"] for x in out if not x["rejected"]]},indent=1)); sys.exit(0 if res["rejected"]==res["count"] else 1)
