#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
B=Path("artifacts/rpl5/bundle").resolve(); A=Path("artifacts/rpl5").resolve()
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_rpl5_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1][:120]
def mut(fn):
    t=Path(tempfile.mkdtemp(prefix="rpl5-t-")); d=t/"b"; shutil.copytree(B,d); fn(d); return d
def v(d):
    p=d/"RPL5_RUN_REPORT.json"; o=json.loads(p.read_text()); o["verdict"]="SWEEP_FAILED"; p.write_text(json.dumps(o,indent=1))
def c(d):
    p=d/"RPL5_RUN_REPORT.json"; o=json.loads(p.read_text()); o["cases"][0]["pass"]=False; p.write_text(json.dumps(o,indent=1))
def m(d):
    p=d/"RPL5_MANIFEST.json"; o=json.loads(p.read_text()); o["headline"]["passed"]=0; p.write_text(json.dumps(o,indent=1))
cases=[]
for n,fn in [("verdict",v),("case",c),("manifest",m)]:
    d=mut(fn); rc,last=run(d); cases.append({"case":n,"rejected":rc!=0,"last":last}); shutil.rmtree(d.parent,ignore_errors=True)
out={"schema":"cain42.rpl5.tamper.v1","count":len(cases),"rejected":sum(1 for x in cases if x["rejected"]),"cases":cases}
(A/"RPL5_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); print("tamper",out["rejected"],"/",out["count"])
if out["rejected"]!=out["count"]: raise SystemExit(1)
