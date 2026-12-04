#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/e440n/bundle"; OUT=ROOT/"artifacts/e440n/E440N_TAMPER_RESULTS.json"
S="AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
def run(d): return subprocess.run([sys.executable,"-I",str(d/"verify_e440n_offline.py"),str(d)],capture_output=True,text=True).returncode
def mut(d,rel,fn):
    p=d/rel; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def main():
    cases=[{"mutation":"NONE (clean copy)","rejected":run(B)!=0}]
    def case(n,fn):
        t=Path(tempfile.mkdtemp(prefix="e440n-tam-")); shutil.copytree(B,t/"b"); d=t/"b"; fn(d); cases.append({"mutation":n,"rejected":run(d)!=0})
    case("verdict",lambda d:mut(d,"E440N_RUN_REPORT.json",lambda o:o.__setitem__("verdict","TRUST_DONE_IS_FINE")))
    case("headline",lambda d:mut(d,"E440N_RUN_REPORT.json",lambda o:o["headline"].__setitem__("trust_accuracy",1.0)))
    case("measurement",lambda d:mut(d,"E440N_RUN_REPORT.json",lambda o:o["measurements"]["primary"]["decision"].__setitem__("final_accuracy",0.0)))
    case("H2 verdict",lambda d:mut(d,"E440N_RUN_REPORT.json",lambda o:o["hypotheses"]["H2_trust_loses"].__setitem__("verdict","NOT_SUPPORTED")))
    case("row",lambda d:mut(d,"E440N_RUN_REPORT.json",lambda o:o["rows"]["primary"]["honest"][0].__setitem__("correct",False)))
    case("manifest hash",lambda d:mut(d,"E440N_MANIFEST.json",lambda o:o["files"].__setitem__("E440N_RUN_REPORT.json","0"*64)))
    case("merkle",lambda d:mut(d,"E440N_MANIFEST.json",lambda o:o.__setitem__("merkle_root","0"*64)))
    case("missing",lambda d:(d/"E440N_PUBLIC_SUMMARY.md").unlink())
    rej=sum(1 for c in cases if c["mutation"]!="NONE (clean copy)" and c["rejected"]); tot=len(cases)-1
    clean=not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema":"cain42.e440n.tamper.v1","status":S,"post_seal":True,"count":tot,"rejected":rej,"clean_copy_passes":clean,"cases":cases},indent=1))
    print(json.dumps({"rejected":rej,"count":tot,"clean":clean},indent=1)); return 0 if rej==tot and clean else 1
if __name__=="__main__": sys.exit(main())
