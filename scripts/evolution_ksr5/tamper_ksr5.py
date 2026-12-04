import json, shutil, subprocess, sys, tempfile
from pathlib import Path
src = Path(sys.argv[1])
def jmut(f, fn):
    def go(d):
        p = d / f; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o, indent=1))
    return go
def flip_row(o): o[0]["witness_detect"] = 1 - o[0]["witness_detect"]
def set_rate(o): o["hypotheses"]["H1_witness_coverage_collapse"]["new"] = 0.9
def set_verdict(o): o["verdict"] = "WITNESS_CHANNEL_GENERALIZES"
def set_calls(o): o["model_calls"] = 7
def drop_row(o): o.pop()
def salt(o): o["salts"][0] = "0" * 32
def prereg(o): o["H1"] = "KNOWN minus NEW >= 0.10"
CASES = {
 "row flip (re-signed)": (jmut("KSR5A_ROWS.json", flip_row), True),
 "H1 rate edit (re-signed)": (jmut("KSR5A_RESULT.json", set_rate), True),
 "verdict flip (re-signed)": (jmut("KSR5A_RESULT.json", set_verdict), True),
 "model calls edit (re-signed)": (jmut("KSR5A_RESULT.json", set_calls), True),
 "dropped row (re-signed)": (jmut("KSR5A_ROWS.json", drop_row), True),
 "salt substitution (re-signed)": (jmut("SALTS_REVEALED.json", salt), True),
 "prereg threshold edit (re-signed)": (jmut("PREREGISTRATION.json", prereg), True),
 "row flip (unsigned)": (jmut("KSR5A_ROWS.json", flip_row), False),
 "deleted limitations (unsigned)": (lambda d: (d / "LIMITATIONS.md").unlink(), False),
}
out = {}
for name, (mut, resign) in CASES.items():
    t = Path(tempfile.mkdtemp()) / "b"; shutil.copytree(src, t); mut(t)
    if resign: subprocess.run([sys.executable, "scripts/evolution_ksr5/sign_ksr5.py", str(t)], capture_output=True)
    r = subprocess.run([sys.executable, "-I", str(t / "verify_ksr5_offline.py"), str(t)], capture_output=True, text=True)
    out[name] = "REJECTED" if r.returncode else "ACCEPTED"
    print(out[name], name)
rej = sum(v == "REJECTED" for v in out.values())
Path("artifacts/ksr5_audit/KSR5A_TAMPER.json").write_text(json.dumps({"cases": out, "rejected": rej, "total": len(out)}, indent=1))
print(f"{rej}/{len(out)} rejected")
