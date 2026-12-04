#!/usr/bin/env python3
"""E327 tamper suite."""
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT / "artifacts/e327"; B = A / "bundle"
PRIV = Path("/root/.cain-e327"); WORK = Path("/tmp/e327-tamper")
EX = {"E327_MANIFEST.json", "E327_SIGNED_BODY.json", "E327_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E327_OMEGA_SEAL.json", "E327_TAMPER_RESULTS.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2: leaves.append(leaves[-1])
        leaves = [sha((leaves[i]+leaves[i+1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV/"e327_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d/"E327_MANIFEST.json").read_text()); man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}; man["merkle_root"] = merkle(files)
    (d/"E327_SIGNED_BODY.json").write_bytes(canon(man)); man["signature"] = k.sign(canon(man)).hex()
    (d/"E327_MANIFEST.json").write_text(json.dumps(man, indent=1)); (d/"MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def load(d,n): return json.loads((d/n).read_text())
def dump(d,n,o): (d/n).write_text(json.dumps(o,indent=1))
def mutate(d,name):
    if name=="final_report_text": open(d/"E327_FINAL_REPORT.md","a").write("\nTampered.\n")
    elif name=="add_source": (d/"live.py").write_text("print('source leak')\n")
    elif name=="signature":
        m=load(d,"E327_MANIFEST.json"); s=m["signature"]; m["signature"]=("0" if s[0]!="0" else "1")+s[1:]; dump(d,"E327_MANIFEST.json",m)
    elif name=="prereg":
        p=load(d,"E327_PREREGISTRATION.json"); p["limits"].append("tampered"); dump(d,"E327_PREREGISTRATION.json",p)
    elif name=="drop_page":
        r=load(d,"E327_RUN_REPORT.json"); r["rows"][0]["status"]=404; dump(d,"E327_RUN_REPORT.json",r)
    elif name=="content":
        r=load(d,"E327_RUN_REPORT.json"); r["rows"][0]["ok"]=False; dump(d,"E327_RUN_REPORT.json",r)
    elif name=="missing":
        r=load(d,"E327_RUN_REPORT.json"); r["homes"]["cainstudio"]["missing"]=["e327"]; dump(d,"E327_RUN_REPORT.json",r)
    elif name=="order":
        r=load(d,"E327_RUN_REPORT.json"); r["homes"]["clawx"]["order_ok"]=False; dump(d,"E327_RUN_REPORT.json",r)
    elif name=="verdict_flip":
        r=load(d,"E327_RUN_REPORT.json"); r["verdict"]="DEFECTS_FOUND"; dump(d,"E327_RUN_REPORT.json",r)
        m=load(d,"E327_MANIFEST.json"); m["label"]="DEFECTS_FOUND"; dump(d,"E327_MANIFEST.json",m)
    elif name=="headline":
        m=load(d,"E327_MANIFEST.json"); m["headline"]["matched"]=0; dump(d,"E327_MANIFEST.json",m)
    elif name=="external": dump(d,"E327_EXTERNAL_REVIEW_STATUS.json",{"status":"OBTAINED","reviewer":"x"})
    else: raise ValueError(name)
SIGNED={"drop_page","content","missing","order","verdict_flip","headline"}
CASES=["final_report_text","add_source","signature","prereg","drop_page","content","missing","order","verdict_flip","headline","external"]
def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); out=[]
    for name in CASES:
        d=WORK/name; shutil.copytree(B,d); mutate(d,name)
        if name in SIGNED: resign(d)
        r=subprocess.run([sys.executable,"-I",str(d/"verify_e327_offline.py"),str(d)],capture_output=True,text=True)
        rej=r.returncode!=0; first=""
        try:
            j=json.loads((r.stdout.strip().splitlines() or [""])[-1]); first=(j.get("failed") or [{}])[0].get("check","")
        except Exception: pass
        out.append({"case":name,"rejected":rej,"first":first}); print(name,"rejected" if rej else "ACCEPTED (BAD)",first)
    res={"schema":"cain42.e327.tamper.v1","count":len(out),"rejected":sum(1 for x in out if x["rejected"]),
         "all_rejected":all(x["rejected"] for x in out),"cases":out}
    (A/"E327_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1))
    print(json.dumps({"count":res["count"],"rejected":res["rejected"],"all_rejected":res["all_rejected"]},indent=1))
    return 0 if res["all_rejected"] else 1
if __name__=="__main__": sys.exit(main())
