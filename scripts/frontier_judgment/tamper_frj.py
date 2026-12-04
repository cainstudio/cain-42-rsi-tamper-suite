#!/usr/bin/env python3
"""FRJ tamper: semantic mutations re-signed with the bundle key must still be rejected."""
import copy, hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization as ser
ROOT = Path(__file__).resolve().parents[2]; B = ROOT / "artifacts/frontier-judgment/bundle"; K = Path("/root/.cain-frj/frj_signing_key.pem")
sys.path.insert(0, str(ROOT / "scripts/frontier_judgment"))
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def merkle(files):
    level = [sha(f"{k}:{v}".encode()) for k, v in sorted(files.items())]
    while len(level) > 1:
        level = [sha((level[i] + (level[i + 1] if i + 1 < len(level) else level[i])).encode()) for i in range(0, len(level), 2)]
    return level[0]
def resign(d):
    k = ser.load_pem_private_key(K.read_bytes(), password=None); man = json.loads((d / "MANIFEST.json").read_text()); man.pop("signature")
    man["files"] = {p.name: sha(p.read_bytes()) for p in sorted(d.iterdir()) if p.is_file() and p.name != "MANIFEST.json"}
    man["merkle_root"] = merkle(man["files"]); man["signature"] = k.sign(canon(man)).hex(); (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
def mut(f, fn):
    def go(d):
        o = json.loads((d / f).read_text()); fn(o); (d / f).write_text(json.dumps(o, indent=1))
    return go
CASES = {
 "regret of the winning arm lowered": mut("FRJ_RUN_REPORT.json", lambda o: o["measurements"]["salt1"]["VOI_STOP"].__setitem__("regret", 1.0)),
 "competitor regret raised": mut("FRJ_RUN_REPORT.json", lambda o: o["measurements"]["salt2"]["VOI_BUDGET"].__setitem__("regret", 99.0)),
 "bootstrap CI shifted": mut("FRJ_RUN_REPORT.json", lambda o: o["paired_ci_competitor_minus_voi_stop"]["salt1"]["NEVER"].__setitem__("lo", 3.0)),
 "hypothesis flipped": mut("FRJ_RUN_REPORT.json", lambda o: o["hypotheses"]["H4_curiosity_is_not_judgment"].__setitem__("verdict", "NOT_SUPPORTED")),
 "hypothesis text rewritten": mut("FRJ_RUN_REPORT.json", lambda o: o["hypotheses"]["H2_knows_when_not_to_experiment"].__setitem__("rule", "VOI_STOP is good")),
 "G4 claimed": mut("FRJ_RUN_REPORT.json", lambda o: o["gates"].__setitem__("G4_open_world_question_discovery", "PASS")),
 "salt swapped": mut("SALTS.json", lambda o: o.__setitem__("salt1", "0" * 64)),
 "memory decision altered": mut("FRJ_MEMORY.json", lambda o: o["entries"]["salt1"][0]["value"].__setitem__("choice", 5)),
 "evaluator record dropped": mut("FRJ_MEMORY.json", lambda o: o["entries"]["salt2"].pop(1)),
 "model calls declared nonzero": mut("FRJ_RUN_REPORT.json", lambda o: o.__setitem__("model_calls", 3)),
}
res = {}
for name, fn in CASES.items():
    t = Path(tempfile.mkdtemp()); d = t / "b"; shutil.copytree(B, d); fn(d); resign(d)
    rc = subprocess.run([sys.executable, "-I", str(d / "verify_frj_offline.py"), str(d)], capture_output=True, text=True).returncode
    res[name] = "REJECTED" if rc != 0 else "ACCEPTED"; shutil.rmtree(t); print(res[name], name)
t = Path(tempfile.mkdtemp()); d = t / "b"; shutil.copytree(B, d); (d / "README.md").write_text("x")
rc = subprocess.run([sys.executable, "-I", str(d / "verify_frj_offline.py"), str(d)], capture_output=True, text=True).returncode
res["file edited without re-signing"] = "REJECTED" if rc else "ACCEPTED"; shutil.rmtree(t)
n = sum(v == "REJECTED" for v in res.values()); print(f"tamper {n}/{len(res)} rejected")
(ROOT / "artifacts/frontier-judgment/FRJ_TAMPER_RESULTS.json").write_text(json.dumps({"rejected": n, "total": len(res), "cases": res}, indent=1))
sys.exit(0 if n == len(res) else 1)
