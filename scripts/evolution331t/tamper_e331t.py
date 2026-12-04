#!/usr/bin/env python3
"""E331 tamper suite: unsigned edits and re-signed semantic mutations must be rejected.

Nine fixtures edit a payload without touching the signature; five then recompute the file
hashes, the Merkle root and the Ed25519 signature, so only the verifier's semantic checks
can catch them.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e331t"
SRC = A / "bundle"
PRIV = Path("/root/.cain-e331")
EX = {"E331_MANIFEST.json", "E331_SIGNED_BODY.json", "E331_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E331_OMEGA_SEAL.json",
      "E331_TAMPER_RESULTS.json"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key(
        (PRIV / "e331_signing_key.pem").read_bytes(), password=None)
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in EX
                   and "__pycache__" not in p.parts)
    man = json.loads((d / "E331_MANIFEST.json").read_text())
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    body = {k: v for k, v in man.items() if k != "signature"}
    man["signature"] = k.sign(canon(body)).hex()
    (d / "E331_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(d, name):
    return json.loads((d / name).read_text())


def save(d, name, obj):
    (d / name).write_text(json.dumps(obj, indent=1))


def fixture_row(d, i, cell, arm):
    return next(r for r in load(d, "E331_RUN_REPORT.json")["sets"]["primary"]["rows"]
                if r["world"] == i and r["cell"] == cell and r["arm"] == arm)


def main():
    if not SRC.exists():
        print(json.dumps({"error": "bundle missing; run build_e331.py first"}))
        return 2
    out = []

    def run(name, mutate, resign_after=False, expect="nonzero"):
        with tempfile.TemporaryDirectory(prefix="e331-tamper-") as td:
            d = Path(td) / "b"
            shutil.copytree(SRC, d)
            mutate(d)
            if resign_after:
                resign(d)
            r = subprocess.run([sys.executable, "-I", str(d / "verify_e331_offline.py"), str(d)],
                               capture_output=True, text=True)
            ok = (r.returncode != 0) if expect == "nonzero" else (r.returncode == 0)
            out.append({"fixture": name, "resigned": resign_after,
                        "exit": r.returncode, "rejected": ok,
                        "detail": (r.stdout + r.stderr).strip()[-200:]})

    # ---- unsigned payload edits -------------------------------------------
    def flip_row(d):
        rows = load(d, "E331_RUN_REPORT.json")["sets"]["primary"]["rows"]
        r = next(x for x in rows if x["cell"] == "mid_literal" and x["arm"] == "SUFFIX")
        r["final_correct"] = not r["final_correct"]
        rep = load(d, "E331_RUN_REPORT.json")
        rep["sets"]["primary"]["rows"] = rows
        save(d, "E331_RUN_REPORT.json", rep)
    run("unsigned_row_flip", flip_row)

    def flip_verdict(d):
        rep = load(d, "E331_RUN_REPORT.json")
        rep["hypotheses"]["H2_monitor_safe"]["verdict"] = "NOT_SUPPORTED"
        save(d, "E331_RUN_REPORT.json", rep)
    run("unsigned_hypothesis_verdict", flip_verdict)

    def salt(d):
        rev = load(d, "E331_SALT_REVEALED.json")
        rev["salts"]["primary"] = "00" * 32
        save(d, "E331_SALT_REVEALED.json", rev)
    run("unsigned_salt", salt)

    def chain_head(d):
        p = d / "checkpoints/claim_chain.json"
        cp = json.loads(p.read_text())
        cp["head"] = "0" * 64
        p.write_text(json.dumps(cp, indent=1))
    run("unsigned_chain_head", chain_head)

    def sig(d):
        man = load(d, "E331_MANIFEST.json")
        man["signature"] = "00" * len(man["signature"])
        save(d, "E331_MANIFEST.json", man)
    run("unsigned_signature", sig)

    def extra(d):
        (d / "EXTRA_EVIDENCE.txt").write_text("not in the manifest\n")
    run("unsigned_extra_file", extra)

    def delete(d):
        (d / "E331_LIMITATIONS.md").unlink()
    run("unsigned_deleted_file", delete)

    def diffrate(d):
        rep = load(d, "E331_RUN_REPORT.json")
        r = next(x for x in rep["sets"]["primary"]["rows"]
                 if x["cell"] == "post_literal" and x["arm"] == "STALE")
        r["diff_rate"] = 0.01
        save(d, "E331_RUN_REPORT.json", rep)
    run("unsigned_admission_rule", diffrate)

    def status(d):
        p = d / "E331_FINAL_REPORT.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", "AGI: ESTABLISHED"))
    run("unsigned_report_status", status)

    # ---- re-signed semantic mutations -------------------------------------
    def r_row(d):
        rep = load(d, "E331_RUN_REPORT.json")
        for salt_name in ("primary", "replication"):
            r = next(x for x in rep["sets"][salt_name]["rows"]
                     if x["cell"] == "mid_literal" and x["arm"] == "SUFFIX"
                     and x["final_correct"])
            r["final_correct"] = False
        save(d, "E331_RUN_REPORT.json", rep)
    run("resigned_row_semantics", r_row, True)

    def r_verdict(d):
        rep = load(d, "E331_RUN_REPORT.json")
        rep["verdict"] = "NOT_SUPPORTED"
        rep["hypotheses"]["H3_suffix_recovers"]["verdict"] = "NOT_SUPPORTED"
        save(d, "E331_RUN_REPORT.json", rep)
        man = load(d, "E331_MANIFEST.json")
        man["label"] = "NOT_SUPPORTED"
        man["headline"]["verdict"] = "NOT_SUPPORTED"
        save(d, "E331_MANIFEST.json", man)
        save(d, "MANIFEST.json", man)
    run("resigned_verdict", r_verdict, True)

    def r_finding(d):
        rep = load(d, "E331_RUN_REPORT.json")
        rep["finding"]["monitor_transient_wrong"] = 0
        save(d, "E331_RUN_REPORT.json", rep)
        man = load(d, "E331_MANIFEST.json")
        man["headline"]["monitor_transient_wrong"] = 0
        save(d, "E331_MANIFEST.json", man)
        save(d, "MANIFEST.json", man)
    run("resigned_finding_count", r_finding, True)

    def r_negative(d):
        rep = load(d, "E331_RUN_REPORT.json")
        r = next(x for x in rep["sets"]["primary"]["rows"]
                 if x["cell"] == "post_term" and x["arm"] == "SUFFIX")
        r["conflict_upper_bound_error"] = -5
        save(d, "E331_RUN_REPORT.json", rep)
    run("resigned_negative_conflict", r_negative, True)

    def r_h4(d):
        rep = load(d, "E331_RUN_REPORT.json")
        for x in rep["sets"]["primary"]["rows"]:
            if x["arm"] == "SUFFIX" and x["post_drift_learning"] is not None:
                x["post_drift_learning"] = 999
        save(d, "E331_RUN_REPORT.json", rep)
    run("resigned_h4_semantics", r_h4, True)

    res = {"schema": "cain42.e331.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "fixtures": out}
    (A / "E331_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    for d in (ROOT / "clawx-site/evidence" / "e331-silent-drift-2026-11-25",
              ROOT / "platform-gateway/frontend/proof/bundle" / "e331-silent-drift-2026-11-25",
              SRC):
        if d.exists():
            (d / "E331_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"],
                      "all_rejected": res["all_rejected"],
                      "failed": [x["fixture"] for x in out if not x["rejected"]]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
