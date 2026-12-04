#!/usr/bin/env python3
"""EVAL-1 tamper suite."""
from __future__ import annotations
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
SRC = Path(__file__).resolve().parent; VER = SRC / "EVAL1_VERIFY.py"
FILES = ("EVAL1_RUN_REPORT.json", "EVAL1_PREREGISTRATION.json", "EVAL1_ENGINE_FREEZE.json",
         "SALTS.revealed.json", "EVAL1_ROWS.json")

def run(d): return subprocess.run([sys.executable, str(VER), str(d)], capture_output=True).returncode == 0
def load(p): return json.loads(p.read_text())
def dump(p, o): p.write_text(json.dumps(o, indent=1, sort_keys=True))

def main():
    cases = []
    def case(name, fn):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for f in FILES: shutil.copy(SRC / f, d / f)
            fn(d); ok = run(d); cases.append({"mutation": name, "accepted": ok})
            print(f"{name:34s} {'ACCEPTED (BAD)' if ok else 'rejected'}")

    def verdict(d):
        p=d/"EVAL1_RUN_REPORT.json"; o=load(p); o["verdict"]="CONFIRMATORY"; dump(p,o)
    def mean(d):
        p=d/"EVAL1_RUN_REPORT.json"; o=load(p); s=list(o["per_salt"])[0]; o["per_salt"][s]["CTD"]+=0.5; dump(p,o)
    def pick(d):
        p=d/"EVAL1_RUN_REPORT.json"; o=load(p); s=list(o["selection"])[0]; o["selection"][s]["CTD"]="b05_wide16"; dump(p,o)
    def spend(d):
        p=d/"EVAL1_RUN_REPORT.json"; o=load(p); s=list(o["spent"])[0]; o["spent"][s]["CTD"]=100; dump(p,o)
    def row(d):
        p=d/"EVAL1_ROWS.json"; o=load(p); o["rows"][0]["yield"]+=1; dump(p,o)
    def dele(d):
        p=d/"EVAL1_ROWS.json"; o=load(p); o["rows"]=o["rows"][:-1]; dump(p,o)
    def salt(d):
        p=d/"SALTS.revealed.json"; o=load(p); o["salts"][0]="0"*32; dump(p,o)
    def status(d):
        p=d/"EVAL1_RUN_REPORT.json"; o=load(p); o["status"]="AGI: ACHIEVED"; dump(p,o)

    for n,f in (("verdict flip",verdict),("per-salt mean +0.5",mean),("selected policy swapped",pick),
                ("allocation spend changed",spend),("row yield +1",row),("row deleted",dele),
                ("salt swapped",salt),("status line forged",status)):
        case(n,f)
    bad=[c for c in cases if c["accepted"]]
    out={"cases":cases,"rejected":len(cases)-len(bad),"accepted":len(bad)}
    (SRC/"EVAL1_TAMPER.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out)); return 0 if not bad else 1

if __name__ == "__main__":
    sys.exit(main())
