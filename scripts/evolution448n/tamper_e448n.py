#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/e448n/bundle"; OUT=ROOT/"artifacts/e448n/E448N_TAMPER_RESULTS.json"
S="AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
def run(d): return subprocess.run([sys.executable,"-I",str(d/"verify_e448n_offline.py"),str(d)],capture_output=True,text=True).returncode
def mut(d,rel,fn):
    p=d/rel; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def main():
    cases=[{"mutation":"NONE (clean copy)","rejected":run(B)!=0}]
    def case(n,fn):
        t=Path(tempfile.mkdtemp(prefix="e448n-tam-")); shutil.copytree(B,t/"b"); d=t/"b"; fn(d); cases.append({"mutation":n,"rejected":run(d)!=0})
    case("verdict",lambda d:mut(d,"E448N_RUN_REPORT.json",lambda o:o.__setitem__("verdict","REEXECUTION_IS_FINE")))
    case("headline",lambda d:mut(d,"E448N_RUN_REPORT.json",lambda o:o["headline"].__setitem__("different_ids",0)))
    case("row idempotent",lambda d:mut(d,"E448N_RUN_REPORT.json",lambda o:o["rows"][0].__setitem__("same_decision_id",True)))
    case("receipt",lambda d:mut(d,"E448N_RUN_REPORT.json",lambda o:o["rows"][0].__setitem__("receipt_verify_1","INVALID")))
    case("tamper verify",lambda d:mut(d,"E448N_RUN_REPORT.json",lambda o:o["rows"][0].__setitem__("tamper_verify","VALID")))
    case("authority",lambda d:mut(d,"E448N_RUN_REPORT.json",lambda o:o["rows"][1]["a"].__setitem__("authorizes",True)))
    case("manifest hash",lambda d:mut(d,"E448N_MANIFEST.json",lambda o:o["files"].__setitem__("E448N_RUN_REPORT.json","0"*64)))
    case("missing",lambda d:(d/"E448N_PUBLIC_SUMMARY.md").unlink())
    rej=sum(1 for c in cases if c["mutation"]!="NONE (clean copy)" and c["rejected"]); tot=len(cases)-1
    clean=not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema":"cain42.e448n.tamper.v1","status":S,"post_seal":True,"count":tot,"rejected":rej,"clean_copy_passes":clean,"cases":cases},indent=1))
    print(json.dumps({"rejected":rej,"count":tot,"clean":clean},indent=1)); return 0 if rej==tot and clean else 1
if __name__=="__main__": sys.exit(main())
