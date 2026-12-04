#!/usr/bin/env python3
"""E422-N post-seal tamper suite: mutate the shipped bundle and require the verifier to fail."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e422n/bundle"
OUT = ROOT / "artifacts/e422n/E422N_TAMPER_RESULTS.json"
S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"


def run(d):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_e422n_offline.py"), str(d)],
                       capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)


def mutate(d, rel, fn):
    p = d / rel
    obj = json.loads(p.read_text())
    fn(obj)
    p.write_text(json.dumps(obj, indent=1))


def main():
    base = json.loads((B / "E422N_RUN_REPORT.json").read_text())
    man = json.loads((B / "E422N_MANIFEST.json").read_text())
    cases = []
    rc, _ = run(B)
    cases.append({"mutation": "NONE (clean copy)", "rejected": rc != 0, "returncode": rc})

    def case(name, fn):
        d = Path(tempfile.mkdtemp(prefix="e422n-tam-"))
        shutil.copytree(B, d / "b")
        d = d / "b"
        fn(d)
        rc, out = run(d)
        cases.append({"mutation": name, "rejected": rc != 0, "returncode": rc,
                      "last": (out.strip().splitlines() or [""])[-3:]})

    case("verdict string", lambda d: mutate(d, "E422N_RUN_REPORT.json",
                                            lambda o: o.__setitem__("verdict", "GUARANTEED_RSI")))
    def flip_row(o):
        o["rows"][0]["solved"] = not o["rows"][0]["solved"]
    case("raw row solved flag", lambda d: mutate(d, "E422N_RUN_REPORT.json", flip_row))
    def h1(o):
        o["hypotheses"]["H1_efficiency"]["ratio"] = 0.10
    case("H1 ratio", lambda d: mutate(d, "E422N_RUN_REPORT.json", h1))
    def h4(o):
        o["hypotheses"]["H4_reaudit_cost"]["share"] = 0.01
    case("H4 share", lambda d: mutate(d, "E422N_RUN_REPORT.json", h4))
    def poison(o):
        r = next(r for r in o["rows"] if r["poison_admitted"] == 1)
        r["poison_admitted"] = 0
    case("poison admitted flag", lambda d: mutate(d, "E422N_RUN_REPORT.json", poison))
    def summary(o):
        got = o["summary"]["primary"]["neg_reaudit"]["clean"]["solved"]
        o["summary"]["primary"]["neg_reaudit"]["clean"]["solved"] = max(0, got - 1)
    case("summary count", lambda d: mutate(d, "E422N_RUN_REPORT.json", summary))
    def manhash(o):
        o["files"]["E422N_RUN_REPORT.json"] = "0" * 64
    case("manifest file hash", lambda d: mutate(d, "E422N_MANIFEST.json", manhash))
    def merkle(o):
        o["merkle_root"] = "0" * 64
    case("merkle root", lambda d: mutate(d, "E422N_MANIFEST.json", merkle))
    case("missing file", lambda d: (d / "E422N_PUBLIC_SUMMARY.md").unlink())

    rejected = sum(1 for c in cases if c["mutation"] != "NONE (clean copy)" and c["rejected"])
    total = len(cases) - 1
    clean = not cases[0]["rejected"]
    res = {"schema": "cain42.e422n.tamper.v1", "status": S,
           "post_seal": True, "bundle_in_bundle": False,
           "note": "run after the OMEGA seal; these mutations are applied to a copy, the sealed bundle is unchanged",
           "count": total, "rejected": rejected, "clean_copy_passes": clean, "cases": cases}
    OUT.write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": rejected, "count": total, "clean": clean}, indent=1))
    return 0 if rejected == total and clean else 1


if __name__ == "__main__":
    sys.exit(main())
