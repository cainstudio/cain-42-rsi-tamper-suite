#!/usr/bin/env python3
"""E423-N post-seal tamper suite."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e424n/bundle"
OUT = ROOT / "artifacts/e424n/E424N_TAMPER_RESULTS.json"
S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"


def run(d):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_e424n_offline.py"), str(d)],
                       capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)


def mutate(d, rel, fn):
    p = d / rel
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def main():
    cases = []
    rc, _ = run(B)
    cases.append({"mutation": "NONE (clean copy)", "rejected": rc != 0, "returncode": rc})

    def case(name, fn):
        t = Path(tempfile.mkdtemp(prefix="e424n-tam-"))
        shutil.copytree(B, t / "b")
        d = t / "b"
        fn(d)
        rc, out = run(d)
        cases.append({"mutation": name, "rejected": rc != 0, "returncode": rc,
                      "last": (out.strip().splitlines() or [""])[-3:]})

    case("verdict string", lambda d: mutate(d, "E424N_RUN_REPORT.json",
                                            lambda o: o.__setitem__("verdict", "HEADCOUNT_PROVEN")))
    def flip(o):
        o["rows"][0]["solved"] = not o["rows"][0]["solved"]
    case("raw row solved", lambda d: mutate(d, "E424N_RUN_REPORT.json", flip))
    def h1(o):
        o["hypotheses"]["H1_index_is_the_mechanism"]["colony_indexed16"] = 0.0
    case("H1 value", lambda d: mutate(d, "E424N_RUN_REPORT.json", h1))
    def h3(o):
        o["hypotheses"]["H3_negatives_shrink_the_working_set"]["colony_indexW2"] = 0.0
    case("H3 value", lambda d: mutate(d, "E424N_RUN_REPORT.json", h3))
    def summary(o):
        g = o["summary"]["primary"]["colony_negW2"]["solved"]
        o["summary"]["primary"]["colony_negW2"]["solved"] = max(0, g - 1)
    case("summary solved", lambda d: mutate(d, "E424N_RUN_REPORT.json", summary))
    def entries(o):
        r = next(r for r in o["rows"] if r["arm"].startswith("colony"))
        r["entries"] = 0
    case("equal-content entries", lambda d: mutate(d, "E424N_RUN_REPORT.json", entries))
    def manhash(o):
        o["files"]["E424N_RUN_REPORT.json"] = "0" * 64
    case("manifest hash", lambda d: mutate(d, "E424N_MANIFEST.json", manhash))
    def merkle(o):
        o["merkle_root"] = "0" * 64
    case("merkle root", lambda d: mutate(d, "E424N_MANIFEST.json", merkle))
    case("missing file", lambda d: (d / "E424N_PUBLIC_SUMMARY.md").unlink())

    rejected = sum(1 for c in cases if c["mutation"] != "NONE (clean copy)" and c["rejected"])
    total = len(cases) - 1
    clean = not cases[0]["rejected"]
    res = {"schema": "cain42.e424n.tamper.v1", "status": S, "post_seal": True,
           "note": "run after the OMEGA seal on a copy; the sealed bundle is unchanged",
           "count": total, "rejected": rejected, "clean_copy_passes": clean, "cases": cases}
    OUT.write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": rejected, "count": total, "clean": clean}, indent=1))
    return 0 if rejected == total and clean else 1


if __name__ == "__main__":
    sys.exit(main())
