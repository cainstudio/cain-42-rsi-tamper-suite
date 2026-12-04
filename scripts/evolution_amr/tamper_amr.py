#!/usr/bin/env python3
"""AMR tamper suite: every mutation must break the standalone auditor."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/amr/bundle"
OUT = ROOT / "artifacts/amr/AMR_TAMPER_RESULTS.json"
S = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / "verify_amr_offline.py"), str(d)],
                          capture_output=True, text=True).returncode


def mut(d, rel, fn):
    p = d / rel
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def main():
    cases = [{"mutation": "NONE (clean copy)", "rejected": run(B) != 0}]

    def case(name, fn):
        t = Path(tempfile.mkdtemp(prefix="amr-tam-"))
        shutil.copytree(B, t / "b")
        fn(t / "b")
        cases.append({"mutation": name, "rejected": run(t / "b") != 0})

    case("verdict", lambda d: mut(d, "AMR_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED")))
    case("anchor verdict", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                         lambda o: o["missions"][0]["anchor"]["response"].__setitem__("verdict", "DENIED")))
    case("tampered digest accepted", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                                   lambda o: o["missions"][0]["anchor"]["tampered_verify"].__setitem__("verdict", "NOTARIZED")))
    case("attack table", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                       lambda o: o["attacks"]["salt1"][9].__setitem__("scoped_rejected", False)))
    case("naive misses", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                       lambda o: o["headline"]["naive_missed"]["salt1"].pop()))
    case("receipt step key", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                           lambda o: o["missions"][0]["receipt"]["steps"][1].__setitem__("key_id", "executor-b")))
    case("forged scope receipt", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                               lambda o: o["forged"]["salt1"]["delegate_out_of_scope"]["steps"][0].__setitem__("signed_epoch", 3)))
    case("cross-host heads", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                           lambda o: o["cross_host"]["result"]["heads"].__setitem__("salt1", "0" * 64)))
    case("ladder", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                 lambda o: o["missions"][0]["campaign"]["gens"][1]["capability"]["L8"].__setitem__("solved", 0)))
    case("hypothesis", lambda d: mut(d, "AMR_RUN_REPORT.json",
                                     lambda o: o["hypotheses"]["H2_scoped_authority"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("salt reveal", lambda d: mut(d, "SALTS.json", lambda o: o.__setitem__("salt1", "00" * 32)))
    case("preregistration", lambda d: mut(d, "AMR_PREREGISTRATION.json",
                                          lambda o: o["hypotheses"].__setitem__("H1_live_anchor", "x")))
    case("manifest file hash", lambda d: mut(d, "AMR_MANIFEST.json",
                                             lambda o: o["files"].__setitem__("AMR_RUN_REPORT.json", "0" * 64)))
    case("merkle root", lambda d: mut(d, "AMR_MANIFEST.json", lambda o: o.__setitem__("merkle_root", "0" * 64)))
    case("missing summary", lambda d: (d / "AMR_PUBLIC_SUMMARY.md").unlink())

    rej = sum(1 for c in cases if c["mutation"] != "NONE (clean copy)" and c["rejected"])
    tot = len(cases) - 1
    clean = not cases[0]["rejected"]
    OUT.write_text(json.dumps({"schema": "cain42.amr.tamper.v1", "status": S, "count": tot,
                               "rejected": rej, "clean_copy_passes": clean, "cases": cases}, indent=1))
    print(json.dumps({"rejected": rej, "count": tot, "clean": clean,
                      "missed": [c["mutation"] for c in cases[1:] if not c["rejected"]]}, indent=1))
    return 0 if rej == tot and clean else 1


if __name__ == "__main__":
    sys.exit(main())
