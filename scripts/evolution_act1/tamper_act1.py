#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; SRC=ROOT/"clawx-site/evidence/act1-real-activation-2026-11-29"
def run(d):
    r=subprocess.run([sys.executable,"-I",str(Path(d)/"verify_act1_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode
def mut(name, fn):
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)/"b"; shutil.copytree(SRC,d); fn(d)
        bad=run(d)!=0; print(("REJECTED " if bad else "MISSED   ")+name); return bad
def je(f,e):
    def g(d):
        p=d/f; o=json.loads(p.read_text()); e(o); p.write_text(json.dumps(o,indent=1,sort_keys=True))
    return g
cases=[
 ("verdict", je("ACT1_RUN_REPORT.json", lambda o: o.__setitem__("verdict","ACTIVATION_SUPPORTED"))),
 ("admitted", je("ACT1_RUN_REPORT.json", lambda o: o["gate"].__setitem__("admitted", True))),
 ("verify f1", je("ACT1_RUN_REPORT.json", lambda o: o["gate"]["verify"].__setitem__("f1", 0.99))),
 ("forced f1", je("ACT1_RUN_REPORT.json", lambda o: o["would_score_if_forced"].__setitem__("f1", 0.99))),
 ("chain sig", je("CHAINS.json", lambda o: o["act1"][0].__setitem__("sig","00"*64))),
 ("ip_hash claim", je("ACT1_RUN_REPORT.json", lambda o: o["data"].__setitem__("ip_hash_selected", True))),
 ("report byte", lambda d: (d/"REPORT.md").write_text((d/"REPORT.md").read_text()+"\n")),
 ("merkle", lambda d: (d/"MERKLE_ROOT.txt").write_text("f"*64+"\n")),
 ("manifest entry", je("MANIFEST.json", lambda o: o["files"].pop(next(iter(o["files"]))))),
]
good=[mut(n,f) for n,f in cases]; print(f"{sum(good)}/{len(good)} rejected"); sys.exit(0 if all(good) else 1)
