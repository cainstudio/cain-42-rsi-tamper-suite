#!/usr/bin/env python3
"""GMR tamper suite: every mutation must break the standalone auditor."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/gmr/bundle"
OUT = ROOT / "artifacts/gmr/GMR_TAMPER_RESULTS.json"
S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / "verify_gmr_offline.py"), str(d)],
                          capture_output=True, text=True).returncode


def mut_json(d, rel, fn):
    p = d / rel
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def main():
    cases = [{"mutation": "NONE (clean copy)", "rejected": run(B) != 0}]

    def case(name, fn):
        t = Path(tempfile.mkdtemp(prefix="gmr-tam-"))
        shutil.copytree(B, t / "b")
        fn(t / "b")
        cases.append({"mutation": name, "rejected": run(t / "b") != 0})

    case("verdict", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                       lambda o: o.__setitem__("verdict", "NOT_SUPPORTED")))
    case("ladder gen2 L12", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                               lambda o: o["headline"]["ladder"]["salt1"]["L12"].__setitem__(2, 0)))
    case("task row solved", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                               lambda o: o["arms"]["FULL"]["salt1"]["gens"][2]["capability"]["L12"]["rows"][0].__setitem__("solved", False)))
    case("attack table", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                            lambda o: o["attacks"]["salt1"][0].__setitem__("full_rejected", False)))
    case("chain-only misses", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                                 lambda o: o["headline"]["chain_only_misses"]["salt1"].append("drop_middle")))
    case("hypothesis verdict", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                                  lambda o: o["hypotheses"]["H3_chain_only_insufficiency"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("receipt step detail", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                                   lambda o: o["arms"]["FULL"]["salt1"]["receipt"]["steps"][9]["detail"]["L12"].__setitem__("solved", 0)))
    case("memory row value", lambda d: mut_json(d, "GMR_MEMORY_salt1.json",
                                                lambda o: o["rows"][0]["payload"].__setitem__("value", "tampered")))
    case("memory row delete", lambda d: mut_json(d, "GMR_MEMORY_salt1.json",
                                                 lambda o: o["rows"].pop(5)))
    case("memory authority flag", lambda d: mut_json(d, "GMR_MEMORY_salt2.json",
                                                     lambda o: o["rows"][3].__setitem__("grants_authority", True)))
    case("preregistration text", lambda d: mut_json(d, "GMR_PREREGISTRATION.json",
                                                    lambda o: o["hypotheses"].__setitem__("H1_capability_ladder", "anything")))
    case("salt reveal", lambda d: mut_json(d, "SALTS.json",
                                           lambda o: o.__setitem__("salt1", "00" * 32)))
    case("cost ratio", lambda d: mut_json(d, "GMR_RUN_REPORT.json",
                                          lambda o: o["costs"]["salt1"].__setitem__("ratio", 0.5)))
    case("manifest file hash", lambda d: mut_json(d, "GMR_MANIFEST.json",
                                                  lambda o: o["files"].__setitem__("GMR_RUN_REPORT.json", "0" * 64)))
    case("merkle root", lambda d: mut_json(d, "GMR_MANIFEST.json",
                                           lambda o: o.__setitem__("merkle_root", "0" * 64)))
    case("missing public summary", lambda d: (d / "GMR_PUBLIC_SUMMARY.md").unlink())

    rej = sum(1 for c in cases if c["mutation"] != "NONE (clean copy)" and c["rejected"])
    tot = len(cases) - 1
    clean = not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema": "cain42.gmr.tamper.v1", "status": S, "count": tot,
                               "rejected": rej, "clean_copy_passes": clean, "cases": cases}, indent=1))
    print(json.dumps({"rejected": rej, "count": tot, "clean": clean,
                      "missed": [c["mutation"] for c in cases[1:] if not c["rejected"]]}, indent=1))
    return 0 if rej == tot and clean else 1


if __name__ == "__main__":
    sys.exit(main())
