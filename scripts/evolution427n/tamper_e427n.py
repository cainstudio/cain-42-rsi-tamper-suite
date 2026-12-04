#!/usr/bin/env python3
"""E427-N post-seal tamper suite."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e427n/bundle"
OUT = ROOT / "artifacts/e427n/E427N_TAMPER_RESULTS.json"
S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"

def run(d):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_e427n_offline.py"), str(d)], capture_output=True, text=True)
    return p.returncode

def mutate(d, rel, fn):
    p = d / rel; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o, indent=1))

def main():
    cases = [{"mutation": "NONE (clean copy)", "rejected": run(B) != 0}]
    def case(name, fn):
        t = Path(tempfile.mkdtemp(prefix="e427n-tam-")); shutil.copytree(B, t / "b"); d = t / "b"; fn(d)
        cases.append({"mutation": name, "rejected": run(d) != 0})
    case("verdict", lambda d: mutate(d, "E427N_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "TRUST_ONE_WORKS")))
    def flip(o): o["rows"][0]["solved"] = not o["rows"][0]["solved"]
    case("raw row", lambda d: mutate(d, "E427N_RUN_REPORT.json", flip))
    case("H2 omit2", lambda d: mutate(d, "E427N_RUN_REPORT.json", lambda o: o["hypotheses"]["H2_majority_minority"].__setitem__("omit2", 1.0)))
    case("H3 rate", lambda d: mutate(d, "E427N_RUN_REPORT.json", lambda o: o["hypotheses"]["H3_union_completeness"].__setitem__("union3_omit2", 0.0)))
    case("H4 examined", lambda d: mutate(d, "E427N_RUN_REPORT.json", lambda o: o["hypotheses"]["H4_union_cost"].__setitem__("examined", 1.0)))
    def summ(o): g = o["summary"]["primary"]["union3"]["omit2"]["solved"]; o["summary"]["primary"]["union3"]["omit2"]["solved"] = max(0, g - 1)
    case("summary", lambda d: mutate(d, "E427N_RUN_REPORT.json", summ))
    case("manifest hash", lambda d: mutate(d, "E427N_MANIFEST.json", lambda o: o["files"].__setitem__("E427N_RUN_REPORT.json", "0" * 64)))
    case("merkle", lambda d: mutate(d, "E427N_MANIFEST.json", lambda o: o.__setitem__("merkle_root", "0" * 64)))
    case("missing file", lambda d: (d / "E427N_PUBLIC_SUMMARY.md").unlink())
    rej = sum(1 for c in cases if c["mutation"] != "NONE (clean copy)" and c["rejected"]); tot = len(cases) - 1
    clean = not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema": "cain42.e427n.tamper.v1", "status": S, "post_seal": True,
                               "count": tot, "rejected": rej, "clean_copy_passes": clean, "cases": cases}, indent=1))
    print(json.dumps({"rejected": rej, "count": tot, "clean": clean}, indent=1))
    return 0 if rej == tot and clean else 1
if __name__ == "__main__":
    sys.exit(main())
