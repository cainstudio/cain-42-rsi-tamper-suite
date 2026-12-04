#!/usr/bin/env python3
"""E433-N post-seal tamper suite."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e433n/bundle"
OUT = ROOT / "artifacts/e433n/E433N_TAMPER_RESULTS.json"
S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"

def run(d):
    return subprocess.run([sys.executable, "-I", str(d / "verify_e433n_offline.py"), str(d)],
                          capture_output=True, text=True).returncode

def mutate(d, rel, fn):
    p = d / rel; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o, indent=1))

def main():
    cases = [{"mutation": "NONE (clean copy)", "rejected": run(B) != 0}]
    def case(name, fn):
        t = Path(tempfile.mkdtemp(prefix="e433n-tam-")); shutil.copytree(B, t / "b"); d = t / "b"; fn(d)
        cases.append({"mutation": name, "rejected": run(d) != 0})
    case("verdict", lambda d: mutate(d, "E433N_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "TRUST_ALWAYS")))
    def flip(o): o["rows"][0]["solved"] = not o["rows"][0]["solved"]
    case("raw row", lambda d: mutate(d, "E433N_RUN_REPORT.json", flip))
    case("frontier cell", lambda d: mutate(d, "E433N_RUN_REPORT.json", lambda o: o["frontier"].__setitem__("1,1", "trust1")))
    case("cell rate", lambda d: mutate(d, "E433N_RUN_REPORT.json", lambda o: o["cells"]["primary"]["1,1"]["union_hash"].__setitem__("rate", 0.0)))
    case("cell work", lambda d: mutate(d, "E433N_RUN_REPORT.json", lambda o: o["cells"]["primary"]["1,1"]["full_scan"].__setitem__("work", 1.0)))
    case("H4 verdict", lambda d: mutate(d, "E433N_RUN_REPORT.json", lambda o: o["hypotheses"]["H4_unrecoverable"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("manifest hash", lambda d: mutate(d, "E433N_MANIFEST.json", lambda o: o["files"].__setitem__("E433N_RUN_REPORT.json", "0" * 64)))
    case("merkle", lambda d: mutate(d, "E433N_MANIFEST.json", lambda o: o.__setitem__("merkle_root", "0" * 64)))
    case("deviations dropped", lambda d: mutate(d, "E433N_DEVIATIONS.json", lambda o: o.__setitem__("deviations", [])))
    case("missing file", lambda d: (d / "E433N_PUBLIC_SUMMARY.md").unlink())
    rej = sum(1 for c in cases if c["mutation"] != "NONE (clean copy)" and c["rejected"]); tot = len(cases) - 1
    clean = not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema": "cain42.e433n.tamper.v1", "status": S, "post_seal": True,
                               "count": tot, "rejected": rej, "clean_copy_passes": clean, "cases": cases}, indent=1))
    print(json.dumps({"rejected": rej, "count": tot, "clean": clean}, indent=1))
    return 0 if rej == tot and clean else 1
if __name__ == "__main__":
    sys.exit(main())
