#!/usr/bin/env python3
"""E330 tamper suite: 18 mutations, signed and unsigned, must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e330"
B = A / "bundle"
PRIV = Path("/root/.cain-e330")
WORK = Path("/tmp/e330-tamper")
EX = {"E330_MANIFEST.json", "E330_SIGNED_BODY.json", "E330_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E330_OMEGA_SEAL.json", "E330_TAMPER_RESULTS.json",
      "E330_ACCEPTANCE_REGISTRY.json"}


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


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e330_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E330_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E330_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E330_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def row(rep, scenario):
    return next(r for r in rep["sets"]["primary"]["rows"] if r["scenario"] == scenario)


def mutate(d, name):
    if name == "final_report_text":
        with open(d / "E330_FINAL_REPORT.md", "a") as fh:
            fh.write("\nTampered.\n")
    elif name in ("add_source", "engine_leak"):
        (d / "attest.py").write_text("# engine leak\n")
    elif name == "salt":
        s = json.loads((d / "E330_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E330_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "chain":
        c = json.loads((d / "checkpoints/claim_chain.json").read_text())
        c["head"] = "0" * 64
        (d / "checkpoints/claim_chain.json").write_text(json.dumps(c))
    elif name == "manifest_signature":
        m = json.loads((d / "E330_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E330_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        q = json.loads((d / "E330_PREREGISTRATION.json").read_text())
        q["limits"].append("tampered")
        (d / "E330_PREREGISTRATION.json").write_text(json.dumps(q))
    elif name == "external":
        (d / "E330_EXTERNAL_REVIEW_STATUS.json").write_text(json.dumps({"status": "PASSED", "reviewer": "nobody"}))
    elif name == "verdict_flip":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        r["verdict"] = "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "LIVE_STATE_ATTESTATION_SUPPORTED"
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E330_MANIFEST.json").read_text())
        m["label"] = r["verdict"]
        (d / "E330_MANIFEST.json").write_text(json.dumps(m))
    elif name == "benign_flip":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        x = row(r, "normal")
        x["verdict"] = "REJECT"
        x["reasons"] = ["STALE"]
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "attack_flip":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        x = row(r, "stale")
        x["verdict"] = "ACCEPT"
        x["reasons"] = []
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "drop_row":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["rows"].pop()
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "reason_remove":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        row(r, "stale")["reasons"] = []
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "benign_feed":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        row(r, "normal")["feed"]["cluster"]["height"] += 1
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "benign_digest":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        row(r, "optional_rank_null")["feed"]["state_digest"] = "0" * 64
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "summary":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        r["summary"]["all"]["benign_accept"] = 0
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "finding":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        r["finding"]["attacks_rejected"] = "0/160"
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "headline":
        m = json.loads((d / "E330_MANIFEST.json").read_text())
        m["headline"]["benign_accept"] = 0
        (d / "E330_MANIFEST.json").write_text(json.dumps(m))
    elif name == "model_calls":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        r["resources"]["model_calls"] = 7
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "api_spend":
        r = json.loads((d / "E330_RUN_REPORT.json").read_text())
        r["resources"]["api_spend_usd"] = 4.2
        (d / "E330_RUN_REPORT.json").write_text(json.dumps(r))
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "benign_flip", "attack_flip", "drop_row", "reason_remove", "benign_feed",
          "benign_digest", "summary", "finding", "headline", "model_calls", "api_spend"}
CASES = ["final_report_text", "add_source", "engine_leak", "salt", "chain", "manifest_signature", "prereg",
         "external", "verdict_flip", "benign_flip", "attack_flip", "drop_row", "reason_remove",
         "benign_feed", "benign_digest", "summary", "finding", "headline", "model_calls", "api_spend"]


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    out = []
    for name in CASES:
        d = WORK / name
        shutil.copytree(B, d)
        mutate(d, name)
        if name in SIGNED:
            resign(d)
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e330_offline.py"), str(d)],
                           capture_output=True, text=True)
        rej = r.returncode != 0
        first = ""
        try:
            j = json.loads((r.stdout.strip().splitlines() or [""])[-1])
            first = (j.get("failed") or [{}])[0].get("check", "")
        except Exception:
            pass
        out.append({"case": name, "signed": name in SIGNED, "rejected": rej,
                    "first_failed_check": first, "returncode": r.returncode})
        print(name, "rejected" if rej else "ACCEPTED (BAD)", first, flush=True)
    res = {"schema": "cain42.e330.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E330_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": res["rejected"], "count": res["count"]}))


if __name__ == "__main__":
    main()
