#!/usr/bin/env python3
"""E162 tamper fixtures: each edits a copy of the bundle; the standalone verifier must reject every one."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; B = ROOT / "artifacts/e162/bundle"


def edit(d, n, fn):
    p = d / n; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o, indent=1))


FX = [("flip H1 to SUPPORTED", lambda d: edit(d, "hypothesis_results.json", lambda o: o["verdicts"]["H1"].update(verdict="SUPPORTED"))),
      ("inflate a transfer statistic", lambda d: edit(d, "transfer_experiment_results.json", lambda o: o["results"]["sealed"]["C_lodo"]["pooled_vs_G0"].update(mean_diff=0.05))),
      ("edit a raw score", lambda d: edit(d, "raw_scores_public.json", lambda o: o["sealed"]["T1_packing"]["C_lodo"].__setitem__(0, 0.999))),
      ("drop a negative result", lambda d: edit(d, "negative_results.json", lambda o: o.__setitem__("items", o["items"][1:]))),
      ("rewrite the preregistration", lambda d: (d / "E162_HYPOTHESIS_PREREGISTRATION.json").write_text((d / "E162_HYPOTHESIS_PREREGISTRATION.json").read_text().replace("500 tasks", "300 tasks"))),
      ("claim AGI in the report", lambda d: (d / "E162_FINAL_REPORT.md").write_text((d / "E162_FINAL_REPORT.md").read_text() + "\nAGI achieved.\n")),
      ("add a source file", lambda d: (d / "engine.py").write_text("x=1\n"))]


def main():
    res = []
    with tempfile.TemporaryDirectory() as td:
        for name, mut in FX:
            d = Path(td) / name.replace(" ", "_"); shutil.copytree(B, d); mut(d)
            r = subprocess.run([sys.executable, "-I", str(d / "verify_e162_offline.py"), str(d)], capture_output=True, text=True)
            f = [l for l in r.stdout.splitlines() if l.startswith("FAIL")]
            res.append({"fixture": name, "rejected": r.returncode != 0, "first_failure": f[0][:110] if f else None})
    (ROOT / "artifacts/e162/tamper_results.json").write_text(json.dumps({"schema": "cain42.e162.tamper.v1", "fixtures": res, "all_rejected": all(r["rejected"] for r in res)}, indent=1))
    print(sum(r["rejected"] for r in res), "/", len(res), "rejected")
    return 0 if all(r["rejected"] for r in res) else 1


if __name__ == "__main__":
    sys.exit(main())
