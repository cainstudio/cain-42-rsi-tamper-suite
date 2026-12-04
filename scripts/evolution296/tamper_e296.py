#!/usr/bin/env python3
"""E296 tamper suite."""
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT / "artifacts/e296"; B = A / "bundle"
PRIV = Path("/root/.cain-e296"); WORK = Path("/tmp/e296-tamper")
EX = {"E296_MANIFEST.json", "E296_SIGNED_BODY.json", "E296_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E296_OMEGA_SEAL.json", "E296_TAMPER_RESULTS.json"}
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
    k = serialization.load_pem_private_key((PRIV/"e296_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d/"E296_MANIFEST.json").read_text()); man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}; man["merkle_root"] = merkle(files)
    (d/"E296_SIGNED_BODY.json").write_bytes(canon(man)); man["signature"] = k.sign(canon(man)).hex()
    (d/"E296_MANIFEST.json").write_text(json.dumps(man, indent=1)); (d/"MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def mutate(d, name):
    if name == "final_report_text":
        open(d/"E296_FINAL_REPORT.md","a").write("\nTampered claim.\n")
    elif name == "add_source": (d/"pin.py").write_text("print('source leak')\n")
    elif name == "salt":
        s=json.loads((d/"E296_SALT_REVEALED.json").read_text()); s["salts"]["primary"]="00"*32; (d/"E296_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "checkpoint_scores": open(d/"checkpoints/gen0/scores.json","a").write(" ")
    elif name == "manifest_signature":
        m=json.loads((d/"E296_MANIFEST.json").read_text()); sig=m["signature"]; m["signature"]=("0" if sig[0]!="0" else "1")+sig[1:]; (d/"E296_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        p=json.loads((d/"E296_PREREGISTRATION.json").read_text()); p["limits"].append("tampered"); (d/"E296_PREREGISTRATION.json").write_text(json.dumps(p))
    elif name == "verdict_flip":
        r=json.loads((d/"E296_RUN_REPORT.json").read_text()); r["verdict"]="NOT_SUPPORTED"; (d/"E296_RUN_REPORT.json").write_text(json.dumps(r))
        m=json.loads((d/"E296_MANIFEST.json").read_text()); m["label"]=r["verdict"]; (d/"E296_MANIFEST.json").write_text(json.dumps(m))
    elif name == "pin_false":
        r=json.loads((d/"E296_RUN_REPORT.json").read_text()); row=next(x for x in r["sets"]["primary"]["rows"] if x["arm"]=="PIN")
        row["accepted"]=True; row["false_accept"]=True; row["accepted_correct"]=False; (d/"E296_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h1_verdict":
        r=json.loads((d/"E296_RUN_REPORT.json").read_text()); r["hypotheses"]["H1_pin_no_false"]["verdict"]="NOT_SUPPORTED"; (d/"E296_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "accepted_correct":
        r=json.loads((d/"E296_RUN_REPORT.json").read_text()); r["sets"]["primary"]["summary"]["A|PIN"]["accepted_correct"]-=1; (d/"E296_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "labels":
        r=json.loads((d/"E296_RUN_REPORT.json").read_text()); r["sets"]["primary"]["summary"]["B|PIN"]["mean_total_labels"]+=1; (d/"E296_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h2_verdict":
        r=json.loads((d/"E296_RUN_REPORT.json").read_text()); r["hypotheses"]["H2_pin_ge_full"]["verdict"]="NOT_SUPPORTED"; (d/"E296_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "episode_n":
        r=json.loads((d/"E296_RUN_REPORT.json").read_text()); r["sets"]["primary"]["summary"]["A|PIN"]["n"]=71; (d/"E296_RUN_REPORT.json").write_text(json.dumps(r))
    else: raise ValueError(name)
SIGNED={"verdict_flip","pin_false","h1_verdict","accepted_correct","labels","h2_verdict","episode_n"}
CASES=["final_report_text","add_source","salt","checkpoint_scores","manifest_signature","prereg","verdict_flip","pin_false","h1_verdict","accepted_correct","labels","h2_verdict","episode_n"]
def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); out=[]
    for name in CASES:
        d=WORK/name; shutil.copytree(B,d); mutate(d,name)
        if name in SIGNED: resign(d)
        r=subprocess.run([sys.executable,"-I",str(d/"verify_e296_offline.py"),str(d)],capture_output=True,text=True)
        rej=r.returncode!=0; first=""
        try:
            j=json.loads((r.stdout.strip().splitlines() or [""])[-1]); first=(j.get("failed") or [{}])[0].get("check","")
        except Exception: pass
        out.append({"case":name,"signed":name in SIGNED,"rejected":rej,"first_failed_check":first,"returncode":r.returncode})
        print(name,"rejected" if rej else "ACCEPTED (BAD)",first,flush=True)
    res={"schema":"cain42.e296.tamper.v1","count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"all_rejected":all(x["rejected"] for x in out),"cases":out}
    (A/"E296_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1)); print(json.dumps({"count":res["count"],"rejected":res["rejected"],"all_rejected":res["all_rejected"]},indent=1))
    return 0 if res["all_rejected"] else 1
if __name__=="__main__": sys.exit(main())
