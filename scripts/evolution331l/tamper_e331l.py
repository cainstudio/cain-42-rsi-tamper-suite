#!/usr/bin/env python3
"""E331-L tamper suite: 9 unsigned edits and 5 re-signed semantic mutations."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e331l"
SRC = A / "bundle"
PRIV = Path("/root/.cain-e331l")
EX = {"E331L_MANIFEST.json", "E331L_SIGNED_BODY.json", "E331L_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E331L_OMEGA_SEAL.json",
      "E331L_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e331l_signing_key.pem").read_bytes(),
                                           password=None)
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in EX
                   and "__pycache__" not in p.parts)
    man = json.loads((d / "E331L_MANIFEST.json").read_text())
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    body = {k: v for k, v in man.items() if k != "signature"}
    man["signature"] = k.sign(canon(body)).hex()
    (d / "E331L_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(d, n):
    return json.loads((d / n).read_text())


def save(d, n, o):
    (d / n).write_text(json.dumps(o, indent=1))


def main():
    if not SRC.exists():
        print(json.dumps({"error": "bundle missing"}))
        return 2
    out = []

    def run(name, mutate, resign_after=False):
        with tempfile.TemporaryDirectory(prefix="e331l-tamper-") as td:
            d = Path(td) / "b"
            shutil.copytree(SRC, d)
            mutate(d)
            if resign_after:
                resign(d)
            r = subprocess.run([sys.executable, "-I", str(d / "verify_e331l_offline.py"), str(d)],
                               capture_output=True, text=True)
            out.append({"fixture": name, "resigned": resign_after, "exit": r.returncode,
                        "rejected": r.returncode != 0,
                        "detail": (r.stdout + r.stderr).strip()[-200:]})

    def flip_row(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        r = next(x for x in rep["sets"]["primary"]["rows"]
                 if x["cell"] == "drift_literal" and x["arm"] == "LEASE_8")
        r["wrong_uses"] += 1
        r["correct_uses"] -= 1
        save(d, "E331L_RUN_REPORT.json", rep)
    run("unsigned_row_flip", flip_row)

    def flip_verdict(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        rep["hypotheses"]["H2_lease8_safe"]["verdict"] = "NOT_SUPPORTED"
        save(d, "E331L_RUN_REPORT.json", rep)
    run("unsigned_hypothesis_verdict", flip_verdict)

    def salt(d):
        rev = load(d, "E331L_SALT_REVEALED.json")
        rev["salts"]["primary"] = "00" * 32
        save(d, "E331L_SALT_REVEALED.json", rev)
    run("unsigned_salt", salt)

    def chain(d):
        p = d / "checkpoints/claim_chain.json"
        cp = json.loads(p.read_text())
        cp["head"] = "0" * 64
        p.write_text(json.dumps(cp, indent=1))
    run("unsigned_chain_head", chain)

    def sig(d):
        man = load(d, "E331L_MANIFEST.json")
        man["signature"] = "00" * len(man["signature"])
        save(d, "E331L_MANIFEST.json", man)
    run("unsigned_signature", sig)

    def extra(d):
        (d / "EXTRA.txt").write_text("unlisted\n")
    run("unsigned_extra_file", extra)

    def delete(d):
        (d / "E331L_LIMITATIONS.md").unlink()
    run("unsigned_deleted_file", delete)

    def diff(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        r = next(x for x in rep["sets"]["primary"]["rows"] if x["cell"] == "drift_term")
        r["diff_rate"] = 0.01
        save(d, "E331L_RUN_REPORT.json", rep)
    run("unsigned_admission_rule", diff)

    def status(d):
        p = d / "E331L_FINAL_REPORT.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL",
                                           "AGI: ESTABLISHED"))
    run("unsigned_report_status", status)

    def r_rows(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        for x in rep["sets"]["primary"]["rows"]:
            if x["arm"] == "LEASE_20" and x["wrong_uses"] == 0:
                x["wrong_uses"] = 4
                x["correct_uses"] -= 4
        save(d, "E331L_RUN_REPORT.json", rep)
    run("resigned_row_semantics", r_rows, True)

    def r_verdict(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        rep["verdict"] = "NOT_SUPPORTED"
        rep["hypotheses"]["H3_cost_safety_frontier"]["verdict"] = "NOT_SUPPORTED"
        save(d, "E331L_RUN_REPORT.json", rep)
        man = load(d, "E331L_MANIFEST.json")
        man["label"] = "NOT_SUPPORTED"
        man["headline"]["verdict"] = "NOT_SUPPORTED"
        save(d, "E331L_MANIFEST.json", man)
        save(d, "MANIFEST.json", man)
    run("resigned_verdict", r_verdict, True)

    def r_finding(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        rep["finding"]["permanent_mean_wrong"] = 0.0
        save(d, "E331L_RUN_REPORT.json", rep)
        man = load(d, "E331L_MANIFEST.json")
        man["headline"]["permanent_mean_wrong"] = 0.0
        save(d, "E331L_MANIFEST.json", man)
        save(d, "MANIFEST.json", man)
    run("resigned_finding", r_finding, True)

    def r_accounting(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        r = next(x for x in rep["sets"]["primary"]["rows"] if x["arm"] == "PERMANENT"
                 and x["cell"] == "drift_literal")
        r["refused_uses"] += 1
        save(d, "E331L_RUN_REPORT.json", rep)
    run("resigned_use_accounting", r_accounting, True)

    def r_h4(d):
        rep = load(d, "E331L_RUN_REPORT.json")
        for x in rep["sets"]["primary"]["rows"]:
            if x["arm"] == "LEASE_8_BATCH5":
                x["lease_labels"] = 500
        save(d, "E331L_RUN_REPORT.json", rep)
    run("resigned_h4_semantics", r_h4, True)

    res = {"schema": "cain42.e331l.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "fixtures": out}
    (A / "E331L_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    for d in (SRC, ROOT / "clawx-site/evidence/e331l-rule-leases-2026-11-25",
              ROOT / "platform-gateway/frontend/proof/bundle/e331l-rule-leases-2026-11-25"):
        if d.exists():
            (d / "E331L_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"],
                      "all_rejected": res["all_rejected"],
                      "failed": [x["fixture"] for x in out if not x["rejected"]]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
