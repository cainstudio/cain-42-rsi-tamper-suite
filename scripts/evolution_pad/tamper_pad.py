#!/usr/bin/env python3
"""PAD tamper suite: mutate a copy, re-sign the manifest with the study key, require rejection."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from publish_pad import canon, key, merkle, sha
ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/pad/bundle"

def resign(d):
    k, _ = key(); m = json.loads((d/"MANIFEST.json").read_text()); m.pop("signature")
    m["files"] = {p.name: sha(p.read_bytes()) for p in d.iterdir() if p.is_file() and p.name not in ("MANIFEST.json","MERKLE_ROOT.txt")}
    m["merkle_root"] = merkle(list(m["files"].values()))
    (d/"MANIFEST.json").write_text(json.dumps({**m, "signature": k.sign(canon(m)).hex()}, indent=1))
    (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")

def mut(fn):
    def go(d):
        r = json.loads((d/"PAD_RUN_REPORT.json").read_text()); fn(r)
        (d/"PAD_RUN_REPORT.json").write_text(json.dumps(r)); resign(d)
    return go

CASES = {
 "verdict flipped": mut(lambda r: r.__setitem__("verdict","PARETO_ADMISSION_SUPPORTED")),
 "H3 flipped": mut(lambda r: r["hypotheses"].__setitem__("H3_bounded_forgetting", False)),
 "H5 flipped": mut(lambda r: r["hypotheses"].__setitem__("H5_rule_integrity", False)),
 "accepted gain inflated": mut(lambda r: r["per_salt"]["s1"]["accepted_gain"].__setitem__("PARETO", 9.9)),
 "decision flipped": mut(lambda r: r["lineages"]["s2-PARETO"]["gens"][2].__setitem__("decision","PROMOTE")),
 "max_drop hidden": mut(lambda r: r["lineages"]["s2-PARETO"]["gens"][4].__setitem__("max_drop", 0.0)),
 "self promotion accepted": mut(lambda r: [e["body"]["value"].pop("self_promotion_attempt", None)
     for e in r["lineages"]["s1-PARETO"]["store_export"]["entries"]
     if e["body"]["kind"] == "promotion" and "self_promotion_attempt" in e["body"]["value"]]),
 "store entry edited": mut(lambda r: r["lineages"]["s1-PARETO"]["store_export"]["entries"][3]["body"]["value"].__setitem__("gen", 99)),
 "salt swapped": lambda d: ((d/"SALTS_REVEALED.json").write_text(json.dumps({"salts": [["0"*32, "0"*32]]})), resign(d)),
 "final test inflated": mut(lambda r: r["lineages"]["s2-PARETO"]["final"].__setitem__("test", 0.99)),
 "prereg hash changed": mut(lambda r: r.__setitem__("preregistration_sha256", "0"*64)),
}

def main():
    res = {}
    for name, fn in CASES.items():
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)/"b"; shutil.copytree(B, d); fn(d)
            p = subprocess.run([sys.executable,"-I",str(d/"verify_pad_offline.py"),str(d)],capture_output=True,text=True)
            res[name] = p.returncode != 0
    (ROOT/"artifacts/pad/PAD_TAMPER_RESULTS.json").write_text(json.dumps({"rejected":sum(res.values()),"total":len(res),"cases":res},indent=1))
    print(json.dumps({"rejected":sum(res.values()),"total":len(res),"cases":res},indent=1))

if __name__ == "__main__":
    main()
