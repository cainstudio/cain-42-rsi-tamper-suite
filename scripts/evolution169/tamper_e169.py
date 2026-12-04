#!/usr/bin/env python3
"""E169 tamper fixtures."""
from __future__ import annotations
import json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/e169/bundle"; A=ROOT/"artifacts/e169"
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_e169_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1] if (r.stdout+r.stderr).strip() else ""
def fx(n,m):
    td=Path(tempfile.mkdtemp(prefix="e169tamper")); d=td/"bundle"; shutil.copytree(B,d); m(d); rc,last=run(d); shutil.rmtree(td,ignore_errors=True)
    return {"fixture":n,"rejected":rc!=0,"returncode":rc,"last":last}
def main():
    def status(d): s=json.loads((d/"E169_EXPERIMENT_SUMMARY.json").read_text()); s["status"]="AGI: ACHIEVED"; (d/"E169_EXPERIMENT_SUMMARY.json").write_text(json.dumps(s))
    def score(d):
        p=d/"raw/campaign_00/sealed.jsonl"; L=p.read_text().splitlines(); r=json.loads(L[0]); r["quality"]=1.0; L[0]=json.dumps(r); p.write_text("\n".join(L)+"\n")
    def pre(d):
        with (d/"E169_PREREGISTRATION.json").open("a") as f: f.write("\n")
    def sig(d):
        m=json.loads((d/"E169_MANIFEST.json").read_text()); m["signature"]="0"*8+m["signature"][8:]; (d/"E169_MANIFEST.json").write_text(json.dumps(m))
    def hh(d):
        m=json.loads((d/"E169_MANIFEST.json").read_text()); k=sorted(m["files"])[0]; m["files"][k]="0"*64; (d/"E169_MANIFEST.json").write_text(json.dumps(m))
    def dele(d): k=sorted(json.loads((d/"E169_MANIFEST.json").read_text())["files"])[0]; (d/k).unlink()
    def add(d): (d/"injected.txt").write_text("x")
    def verd(d):
        h=json.loads((d/"E169_HYPOTHESIS_RESULTS.json").read_text()); h["hypotheses"]["H1"]["verdict"]="CONTRADICTED"; (d/"E169_HYPOTHESIS_RESULTS.json").write_text(json.dumps(h))
    F=[("status overclaim",status),("sealed score changed",score),("prereg changed",pre),("signature altered",sig),("hash altered",hh),("file deleted",dele),("unlisted file",add),("H1 verdict flipped",verd)]
    res=[fx(n,m) for n,m in F]; out={"schema":"cain42.e169.tamper.v1","fixtures":res,"all_rejected":all(r["rejected"] for r in res),"count":len(res)}
    (A/"E169_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); print(json.dumps({"all_rejected":out["all_rejected"],"count":out["count"]},indent=1)); return 0 if out["all_rejected"] else 1
if __name__=="__main__": sys.exit(main())
