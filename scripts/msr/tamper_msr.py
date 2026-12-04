#!/usr/bin/env python3
"""Re-signed semantic tamper suite: each mutation is re-signed with the study key, so only re-derivation can reject it."""
import json, shutil, subprocess, sys, tempfile, hashlib
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT / "artifacts/msr"; B = A / "bundle"
sys.path.insert(0, str(ROOT / "scripts/msr")); import finalize_msr as F
def resign(d):
    man = json.loads((d / "MSR_MANIFEST.json").read_text()); man.pop("signature")
    man["files"] = {f: hashlib.sha256((d / f).read_bytes()).hexdigest() for f in man["files"]}
    l = sorted(man["files"].values())
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [hashlib.sha256((l[i] + l[i + 1]).encode()).hexdigest() for i in range(0, len(l), 2)]
    man["merkle_root"] = l[0]; k, _ = F.key(); man["signature"] = k.sign(F.canon(man)).hex()
    (d / "MSR_MANIFEST.json").write_text(json.dumps(man, indent=1))
def edit(f, fn, sign=True):
    def g(d):
        p = d / f; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o))
        if sign: resign(d)
    return g
def fl(o, path, v):
    for k in path[:-1]: o = o[k]
    o[path[-1]] = v
cases = {
 "verdict flip": edit("MSR_RUN_REPORT.json", lambda o: fl(o, ["verdict"], "L3_META_SEARCH_IMPROVEMENT_SUPPORTED" if o["verdict"] == "NOT_SUPPORTED" else "NOT_SUPPORTED")),
 "selection swap": edit("MSR_RUN_REPORT.json", lambda o: fl(o, ["stage1", "selected"], "SH" if o["stage1"]["selected"] != "SH" else "RAND")),
 "H4 flip": edit("MSR_RUN_REPORT.json", lambda o: fl(o, ["hypotheses", "H4", "verdict"], "SUPPORTED" if o["hypotheses"]["H4"]["verdict"] != "SUPPORTED" else "NOT_SUPPORTED")),
 "comparison mean": edit("MSR_RUN_REPORT.json", lambda o: fl(o, ["results", "comparisons", "T", "GEN2-HC", "mean"], 0.05)),
 "output theta": edit("MSR_RUN_REPORT.json", lambda o: fl(o, ["outputs", "HC", 0, "theta"], o["outputs"]["RAND"][3]["theta"] if o["outputs"]["RAND"][3]["theta"] != o["outputs"]["HC"][0]["theta"] else o["outputs"]["SH"][5]["theta"])),
 "table cell": edit("MSR_TABLE_test.json", lambda o: fl(o, ["0", next(iter(o["0"]))], 0.5)),
 "metadev cell": edit("MSR_TABLE_metadev.json", lambda o: [fl(o, [c, k], v + 0.2) for c in o for k, v in list(o[c].items())[:60]]),
 "salt": edit("MSR_SALT_REVEALED.json", lambda o: fl(o, ["salt"], "0" * 64)),
 "unsigned edit": edit("MSR_RUN_REPORT.json", lambda o: fl(o, ["status"], "AGI: ACHIEVED"), sign=False),
}
res = []
for n, fn in cases.items():
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"; shutil.copytree(B, d); fn(d)
        v = subprocess.run([sys.executable, "-I", str(d / "verify_msr_offline.py"), str(d)], capture_output=True, text=True)
        res.append({"case": n, "rejected": v.returncode != 0})
out = {"count": len(res), "rejected": sum(r["rejected"] for r in res), "cases": res}
(A / "MSR_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1)); print(out["rejected"], "/", out["count"])
