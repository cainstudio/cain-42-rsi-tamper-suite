#!/usr/bin/env python3
"""OMR tamper suite."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/omr/bundle"; OUT=ROOT/"artifacts/omr/OMR_TAMPER_RESULTS.json"
S="AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
def run(d): return subprocess.run([sys.executable,"-I",str(d/"verify_omr_offline.py"),str(d)],capture_output=True,text=True).returncode
def mut(d,rel,fn):
    p=d/rel; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def main():
    cases=[{"mutation":"NONE (clean copy)","rejected":run(B)!=0}]
    def case(n,fn):
        t=Path(tempfile.mkdtemp(prefix="omr-tam-")); shutil.copytree(B,t/"b"); fn(t/"b")
        cases.append({"mutation":n,"rejected":run(t/"b")!=0})
    case("verdict",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o.__setitem__("verdict","NOT_SUPPORTED")))
    case("seal verdict",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["missions"][0]["seals"][0].__setitem__("verdict","ALLOWED")))
    case("seal signature",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["missions"][0]["seals"][0].__setitem__("signature_b64","AAAA")))
    case("step decision",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["missions"][0]["receipt"]["steps"][1]["detail"].__setitem__("decision_id","fd_fake")))
    case("attack table",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["attacks"]["mission1"][0].__setitem__("operational_rejected",False)))
    case("naive misses",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["headline"]["naive_missed"]["mission1"].pop()))
    case("anchor",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["missions"][0]["anchor"]["response"].__setitem__("verdict","DENIED")))
    case("cross host heads",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["cross_host"]["result"]["heads"].__setitem__("mission1","0"*64)))
    case("nonce",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["missions"][0]["receipt"]["header"].__setitem__("freeze_nonce_sha256","0"*64)))
    case("hypothesis",lambda d:mut(d,"OMR_RUN_REPORT.json",lambda o:o["hypotheses"]["H2_operational_verifier"].__setitem__("verdict","NOT_SUPPORTED")))
    case("manifest hash",lambda d:mut(d,"OMR_MANIFEST.json",lambda o:o["files"].__setitem__("OMR_RUN_REPORT.json","0"*64)))
    case("merkle",lambda d:mut(d,"OMR_MANIFEST.json",lambda o:o.__setitem__("merkle_root","0"*64)))
    case("missing summary",lambda d:(d/"OMR_PUBLIC_SUMMARY.md").unlink())
    rej=sum(1 for c in cases if c["mutation"]!="NONE (clean copy)" and c["rejected"]); tot=len(cases)-1
    clean=not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema":"cain42.omr.tamper.v1","status":S,"count":tot,"rejected":rej,"clean_copy_passes":clean,"cases":cases},indent=1))
    print(json.dumps({"rejected":rej,"count":tot,"clean":clean,"missed":[c["mutation"] for c in cases[1:] if not c["rejected"]]},indent=1))
    return 0 if rej==tot and clean else 1
if __name__=="__main__": sys.exit(main())
