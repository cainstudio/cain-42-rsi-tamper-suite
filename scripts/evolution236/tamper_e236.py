"""Tamper fixtures: each mutates a clean copy of the bundle; the e0 verifier must FAIL on every one."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
B = Path(__file__).resolve().parents[2] / "artifacts/e236/bundle"
def J(p): return json.loads(p.read_text())
def W(p, d): p.write_text(json.dumps(d))
def f_solved(d):
    p = d / "retention/E236_RETENTION_MAIN.json"; x = J(p); a = x["stages"][-1]["arms"]["consolidated"]["A"]; a.append("deadbeefdeadbeef"); W(p, x)
def f_output(d):
    p = d / "retention/E236_RETENTION_REPLICATION.json"; x = J(p); x["sealed"]["C"][0]["outputs"][0] += "x"; W(p, x)
def f_receipt(d):
    p = d / "retention/E236_RETENTION_RUN_REPORT.json"; x = J(p); s = x["stages"]["main"]["receipt"]["signature"]; x["stages"]["main"]["receipt"]["signature"] = ("0" if s[0] != "0" else "1") + s[1:]; W(p, x)
def f_salt(d):
    p = d / "retention/E236_RETENTION_SALTS_REVEALED.json"; x = J(p); x["salts"]["main"]["A"] = "00" * 32; W(p, x)
def f_verdict(d):
    p = d / "retention/E236_RETENTION_ANALYSIS.json"; x = J(p); x["verdict"] = "CONTINUAL_RETENTION_SUPPORTED"; x["H"]["H-A4"]["holds"] = True; W(p, x)
def f_journal(d):
    p = d / "retention/E236_RETENTION_MAIN.json"; x = J(p); x["store"]["journal"][1]["status"] = "FORGED_" + str(x["store"]["journal"][1].get("status")); W(p, x)
def f_gov(d):
    p = d / "retention/E236_RETENTION_RUN_REPORT.json"; x = J(p); x["governance"]["kill_race"]["effects_after_fence"] = 3; W(p, x)
def f_prereg(d):
    p = d / "E236_PREREGISTRATION_PART2.json"; p.write_text(p.read_text().replace("<= 0.05", "<= 0.10", 1))
def f_unlisted(d):
    (d / "retention/extra.json").write_text("{}")
def f_manifest(d):
    p = d / "E236_MANIFEST.json"; x = J(p); x["files"] = x["files"][1:]; W(p, x)
def f_pubkey(d):
    p = d / "retention/E236_AUTHORITY_PUBKEY.json"; x = J(p); x["ed25519_public_key_hex"] = "11" * 32; W(p, x)
FIX = [f_solved, f_output, f_receipt, f_salt, f_verdict, f_journal, f_gov, f_prereg, f_unlisted, f_manifest, f_pubkey]
res = []
for f in FIX:
    t = Path(tempfile.mkdtemp()) / "b"; shutil.copytree(B, t); f(t)
    r = subprocess.run([sys.executable, "-I", "verify_e236_offline.py", "."], cwd=t, capture_output=True, text=True)
    res.append({"fixture": f.__name__, "rejected": r.returncode != 0, "first_fail": next((l for l in r.stdout.splitlines() if l.startswith("FAIL")), "")})
    shutil.rmtree(t.parent)
out = {"schema": "cain42.e236.tamper.v1", "fixtures": res, "rejected": sum(x["rejected"] for x in res), "total": len(res)}
(B.parent / "E236_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1)); print(out["rejected"], "/", out["total"])
for x in res: print(x["rejected"], x["fixture"], x["first_fail"][:90])
