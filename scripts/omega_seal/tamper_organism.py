#!/usr/bin/env python3
"""Tamper fixtures for an OMEGA-SEALed organism run: each edits a copy and the standalone verifier must reject it.
  python3 scripts/omega_seal/tamper_organism.py RUN_DIR        (writes RUN_DIR/tamper_results.json; exit 0 iff all rejected)
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

V = Path(__file__).with_name("verify_omega_organism.py")


def lines(p):
    return p.read_text().splitlines()


def fixtures():
    def drop_seal(d):
        L = lines(d / "decisions.jsonl"); (d / "decisions.jsonl").write_text("\n".join(L[1:]) + "\n")

    def flip_no(d):
        L = [json.loads(x) for x in lines(d / "decisions.jsonl")]
        for x in L:
            if not x["seal"]["authorizes"]:
                x["seal"]["authorizes"] = True; x["seal"]["verdict"] = "ALLOWED"; break
        (d / "decisions.jsonl").write_text("".join(json.dumps(x, sort_keys=True) + "\n" for x in L))

    def renumber(d):
        L = [json.loads(x) for x in lines(d / "decisions.jsonl")]
        L[0]["seal"]["seal_number"] = 999999; L[0]["seal"]["seal_label"] = "OMEGA-000999999"
        (d / "decisions.jsonl").write_text("".join(json.dumps(x, sort_keys=True) + "\n" for x in L))

    def reuse_seal(d):
        L = lines(d / "effects.jsonl"); e = json.loads(L[0]); e["fit_index"] = 999999
        (d / "effects.jsonl").write_text("\n".join(L + [json.dumps(e, sort_keys=True)]) + "\n")

    def unsealed_effect(d):
        L = lines(d / "effects.jsonl"); e = json.loads(L[0]); e.pop("seal_id", None)
        (d / "effects.jsonl").write_text("\n".join(L + [json.dumps(e, sort_keys=True)]) + "\n")

    def inflate(d):
        s = json.loads((d / "summary.json").read_text()); s["fits_with_seal"] += 1; (d / "summary.json").write_text(json.dumps(s))
    return [("drop-a-seal", drop_seal), ("flip-NO-to-YES", flip_no), ("renumber-a-seal", renumber),
            ("reuse-a-seal-for-a-second-effect", reuse_seal), ("effect-without-seal", unsealed_effect),
            ("inflate-summary", inflate)]


def main(run):
    run = Path(run)
    res = []
    with tempfile.TemporaryDirectory() as td:
        for name, mut in fixtures():
            d = Path(td) / name
            shutil.copytree(run, d, ignore=shutil.ignore_patterns("*.db", "tamper_results.json"))
            mut(d)
            r = subprocess.run([sys.executable, "-I", str(V), str(d)], capture_output=True, text=True)
            fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL")]
            res.append({"fixture": name, "verifier_exit": r.returncode, "rejected": r.returncode != 0,
                        "first_failure": fails[0][:140] if fails else None})
    (run / "tamper_results.json").write_text(json.dumps(res, indent=1))
    for r in res:
        print(("REJECTED " if r["rejected"] else "ACCEPTED!! ") + r["fixture"])
    return 0 if all(r["rejected"] for r in res) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
