#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/e446n/bundle"; OUT=ROOT/"artifacts/e446n/E446N_TAMPER_RESULTS.json"
S="AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
def run(d): return subprocess.run([sys.executable,"-I",str(d/"verify_e446n_offline.py"),str(d)],capture_output=True,text=True).returncode
def mut(d,rel,fn):
    p=d/rel; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def main():
    cases=[{"mutation":"NONE (clean copy)","rejected":run(B)!=0}]
    def case(n,fn):
        t=Path(tempfile.mkdtemp(prefix="e446n-tam-")); shutil.copytree(B,t/"b"); d=t/"b"; fn(d); cases.append({"mutation":n,"rejected":run(d)!=0})
    case("verdict",lambda d:mut(d,"E446N_RUN_REPORT.json",lambda o:o.__setitem__("verdict","GATEWAY_UNBREAKABLE")))
    case("headline",lambda d:mut(d,"E446N_RUN_REPORT.json",lambda o:o["headline"].__setitem__("recovered",0)))
    case("seal verify",lambda d:mut(d,"E446N_RUN_REPORT.json",lambda o:o["records"][0].__setitem__("seal_verify","INVALID")))
    case("authority",lambda d:mut(d,"E446N_RUN_REPORT.json",lambda o:o["records"][1].__setitem__("authorizes",True)))
    case("duplicate digest",lambda d:mut(d,"E446N_RUN_REPORT.json",lambda o:o["records"][1].__setitem__("digest",o["records"][0]["digest"])))
    case("manifest hash",lambda d:mut(d,"E446N_MANIFEST.json",lambda o:o["files"].__setitem__("E446N_RUN_REPORT.json","0"*64)))
    case("merkle",lambda d:mut(d,"E446N_MANIFEST.json",lambda o:o.__setitem__("merkle_root","0"*64)))
    case("missing",lambda d:(d/"E446N_PUBLIC_SUMMARY.md").unlink())
    rej=sum(1 for c in cases if c["mutation"]!="NONE (clean copy)" and c["rejected"]); tot=len(cases)-1
    clean=not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema":"cain42.e446n.tamper.v1","status":S,"post_seal":True,"count":tot,"rejected":rej,"clean_copy_passes":clean,"cases":cases},indent=1))
    print(json.dumps({"rejected":rej,"count":tot,"clean":clean},indent=1)); return 0 if rej==tot and clean else 1
if __name__=="__main__": sys.exit(main())
