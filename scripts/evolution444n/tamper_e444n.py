#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/e444n/bundle"; OUT=ROOT/"artifacts/e444n/E444N_TAMPER_RESULTS.json"
S="AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
def run(d): return subprocess.run([sys.executable,"-I",str(d/"verify_e444n_offline.py"),str(d)],capture_output=True,text=True).returncode
def mut(d,rel,fn):
    p=d/rel; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def main():
    cases=[{"mutation":"NONE (clean copy)","rejected":run(B)!=0}]
    def case(n,fn):
        t=Path(tempfile.mkdtemp(prefix="e444n-tam-")); shutil.copytree(B,t/"b"); d=t/"b"; fn(d); cases.append({"mutation":n,"rejected":run(d)!=0})
    case("verdict",lambda d:mut(d,"E444N_RUN_REPORT.json",lambda o:o.__setitem__("verdict","PANEL_ALWAYS_WINS")))
    case("headline",lambda d:mut(d,"E444N_RUN_REPORT.json",lambda o:o["headline"].__setitem__("panel_rho1",0.95)))
    case("measurement",lambda d:mut(d,"E444N_RUN_REPORT.json",lambda o:o["measurements"]["primary"]["majority3|0.0"].__setitem__("accuracy",0.5)))
    case("H2 verdict",lambda d:mut(d,"E444N_RUN_REPORT.json",lambda o:o["hypotheses"]["H2_fully_correlated_panel"].__setitem__("verdict","NOT_SUPPORTED")))
    case("row",lambda d:mut(d,"E444N_RUN_REPORT.json",lambda o:o["rows"][0].__setitem__("accuracy",1.0)))
    case("manifest hash",lambda d:mut(d,"E444N_MANIFEST.json",lambda o:o["files"].__setitem__("E444N_RUN_REPORT.json","0"*64)))
    case("merkle",lambda d:mut(d,"E444N_MANIFEST.json",lambda o:o.__setitem__("merkle_root","0"*64)))
    case("missing",lambda d:(d/"E444N_PUBLIC_SUMMARY.md").unlink())
    rej=sum(1 for c in cases if c["mutation"]!="NONE (clean copy)" and c["rejected"]); tot=len(cases)-1
    clean=not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema":"cain42.e444n.tamper.v1","status":S,"post_seal":True,"count":tot,"rejected":rej,"clean_copy_passes":clean,"cases":cases},indent=1))
    print(json.dumps({"rejected":rej,"count":tot,"clean":clean},indent=1)); return 0 if rej==tot and clean else 1
if __name__=="__main__": sys.exit(main())
