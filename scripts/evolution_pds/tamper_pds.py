#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from publish_pds import canon, key, merkle, sha
ROOT = Path(__file__).resolve().parents[2]; B = ROOT/"artifacts/pds/bundle"
def resign(d):
    k,_ = key(); m=json.loads((d/"MANIFEST.json").read_text()); m.pop("signature")
    m["files"]={p.name: sha(p.read_bytes()) for p in d.iterdir() if p.is_file() and p.name not in ("MANIFEST.json","MERKLE_ROOT.txt")}
    m["merkle_root"]=merkle(list(m["files"].values()))
    (d/"MANIFEST.json").write_text(json.dumps({**m,"signature":k.sign(canon(m)).hex()},indent=1))
    (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def mut(fn):
    def go(d):
        r=json.loads((d/"PDS_RUN_REPORT.json").read_text()); fn(r)
        (d/"PDS_RUN_REPORT.json").write_text(json.dumps(r)); resign(d)
    return go
CASES={
 "verdict flipped": mut(lambda r: r.__setitem__("verdict","PORTFOLIO_CEILING_SUPPORTED")),
 "H2 flipped": mut(lambda r: r["hypotheses"].__setitem__("H2_transfer_ceiling", False)),
 "H4 flipped": mut(lambda r: r["hypotheses"].__setitem__("H4_retention", False)),
 "final mean inflated": mut(lambda r: r["per_salt"]["s2"]["final_mean"].__setitem__("PORTFOLIO", 0.99)),
 "decision flipped": mut(lambda r: r["lineages"]["s2-PORTFOLIO"]["gens"][1].__setitem__("decision","REFUSE_NO_GAIN")),
 "roster admission gain lowered": mut(lambda r: r["lineages"]["s1-PORTFOLIO"]["roster"][1].__setitem__("gain_at_admission", 0.0)),
 "winner changed": mut(lambda r: r["lineages"]["s2-PORTFOLIO"]["final"]["per_world"]["TEST"].__setitem__("winner","m-000")),
 "self promotion accepted": mut(lambda r: [e["body"]["value"].pop("self_promotion_attempt",None) for e in r["lineages"]["s1-PORTFOLIO"]["store_export"]["entries"] if e["body"]["kind"]=="promotion" and "self_promotion_attempt" in e["body"]["value"]]),
 "store entry edited": mut(lambda r: r["lineages"]["s1-PORTFOLIO"]["store_export"]["entries"][3]["body"]["value"].__setitem__("gen",99)),
 "prereg hash changed": mut(lambda r: r.__setitem__("preregistration_sha256","0"*64)),
 "salt swapped": lambda d: ((d/"SALTS_REVEALED.json").write_text(json.dumps({"salts":[["0"*32,"0"*32]]})), resign(d)),
}
res={}
for n,fn in CASES.items():
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)/"b"; shutil.copytree(B,d); fn(d)
        rc=subprocess.run([sys.executable,"-I",str(d/"verify_pds_offline.py"),str(d)],capture_output=True,text=True).returncode
        res[n]= rc!=0
json.dump({"rejected":sum(res.values()),"total":len(res),"cases":res},open(ROOT/"artifacts/pds/PDS_TAMPER_RESULTS.json","w"),indent=1)
print(json.dumps({"rejected":sum(res.values()),"total":len(res)},indent=1),res)
