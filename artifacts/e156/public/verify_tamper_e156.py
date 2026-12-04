#!/usr/bin/env python3
"""E156 tamper fixtures: each forgery on a copy (manifest re-hashed, so only the substantive checks can catch it) must fail."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
B = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
def ej(f):
    def g(p):
        d = json.loads(p.read_text()); f(d); p.write_text(json.dumps(d, indent=1))
    return g
def flip(p):
    ls = p.read_text().splitlines(); r = json.loads(ls[0]); r["discovery"] = not r["discovery"]; ls[0] = json.dumps(r, sort_keys=True, separators=(",", ":")); p.write_text("\n".join(ls) + "\n")
FIX = {"flip_a_discovery": ("raw/rows.jsonl", flip), "drop_a_row": ("raw/rows.jsonl", lambda p: p.write_text("\n".join(p.read_text().splitlines()[1:]) + "\n")),
       "change_primary": ("analysis.json", ej(lambda d: d["primary"].__setitem__("verdict", "NOT_REPLICATED" if d["primary"]["verdict"] == "REPLICATED" else "REPLICATED"))),
       "change_snapshot": ("e156-snapshot.json", ej(lambda d: d["primary"].__setitem__("diff", 0.5))), "edit_prereg": ("preregistration.json", ej(lambda d: d["design"]["confirmatory"]["families"].__setitem__("bool", 899))),
       "edit_forecast": ("forecast.json", ej(lambda d: d["forecast"]["bool"].__setitem__("p_replicated", 0.99))), "swap_salt": ("raw/salt_commitment.json", ej(lambda d: d.__setitem__("salt_sha256", "0" * 64))),
       "claim_agi": ("e156-snapshot.json", ej(lambda d: d["status"].__setitem__("AGI", "ESTABLISHED")))}
def verify(d):
    o = subprocess.run([sys.executable, "-I", str(d / "verify_e156_offline.py"), str(d)], capture_output=True, text=True); fails = [l for l in o.stdout.splitlines() if l.startswith("FAIL")]
    return o.returncode == 0, fails
def rehash(d):
    m = json.loads((d / "MANIFEST.json").read_text()); m["files"] = {f: hashlib.sha256((d / f).read_bytes()).hexdigest() for f in m["files"]}; (d / "MANIFEST.json").write_text(json.dumps(m))
res = {"baseline_passes": verify(B)[0]}
for n, (rel, f) in FIX.items():
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"; shutil.copytree(B, d); f(d / rel); rehash(d); ok, fails = verify(d)
        sub = [x for x in fails if not any(k in x for k in ("every file", "Merkle", "manifest signature"))]
        res[n] = "REJECTED" if not ok and sub else "ACCEPTED (BAD)"
res["all_rejected"] = all(v == "REJECTED" for k, v in res.items() if k != "baseline_passes")
print(json.dumps(res, indent=1)); sys.exit(0 if res["baseline_passes"] and res["all_rejected"] else 1)
