#!/usr/bin/env python3
"""E321 tamper suite: every mutation must be rejected by the standalone verifier."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e321"
B = A / "bundle"
PRIV = Path("/root/.cain-e321")
WORK = Path("/tmp/e321-tamper")
EX = {"E321_MANIFEST.json", "E321_SIGNED_BODY.json", "E321_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E321_OMEGA_SEAL.json",
      "E321_TAMPER_RESULTS.json", "E321_ACCEPTANCE_REGISTRY.json"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode())
                  for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e321_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E321_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and
                   "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E321_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E321_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E321_FINAL_REPORT.md", "a").write("\nTampered claim.\n")
    elif name == "add_source":
        (d / "identify.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E321_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E321_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "chain":
        p = d / "checkpoints/claim_chain.json"
        c = json.loads(p.read_text())
        c["head"] = "0" * 64
        p.write_text(json.dumps(c))
    elif name == "manifest_signature":
        m = json.loads((d / "E321_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E321_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        p = json.loads((d / "E321_PREREGISTRATION.json").read_text())
        p["limits"].append("tampered")
        (d / "E321_PREREGISTRATION.json").write_text(json.dumps(p))
    elif name == "verdict_flip":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["verdict"] = "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "THRESHOLD_SELECTION_SUPPORTED"
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E321_MANIFEST.json").read_text())
        m["label"] = r["verdict"]
        (d / "E321_MANIFEST.json").write_text(json.dumps(m))
    elif name == "false_accept_row":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        row = next(x for x in r["sets"]["primary"]["rows"] if x["arm"] == "POOL05")
        row["accepted"] = True
        row["false_accept"] = True
        row["correct"] = False
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h1_verdict":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["hypotheses"]["H1_selection_gain_primary"]["verdict"] = "NOT_SUPPORTED"
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "accepted_correct":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["B|two_decoy4|POOL05"]["accepted_correct"] -= 1
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h4_counts":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["hypotheses"]["H6_none_safe_not_live"]["none_failed"] += 1
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "claim_count":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["resources"]["claims"] = 300
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "drop_row":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["rows"].pop()
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "label":
        m = json.loads((d / "E321_MANIFEST.json").read_text())
        m["label"] = "NOT_SUPPORTED" if m["label"] != "NOT_SUPPORTED" else "THRESHOLD_SELECTION_SUPPORTED"
        (d / "E321_MANIFEST.json").write_text(json.dumps(m))
    elif name == "truth_in":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["soundness"]["truth_in"] = 0
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "model_calls":
        r = json.loads((d / "E321_RUN_REPORT.json").read_text())
        r["resources"]["model_calls"] = 5
        (d / "E321_RUN_REPORT.json").write_text(json.dumps(r))
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "false_accept_row", "h1_verdict", "accepted_correct", "h4_counts",
          "claim_count", "drop_row", "label", "truth_in", "model_calls"}
CASES = ["final_report_text", "add_source", "salt", "chain", "manifest_signature", "prereg",
         "verdict_flip", "false_accept_row", "h1_verdict", "accepted_correct", "h4_counts",
         "claim_count", "drop_row", "label", "truth_in", "model_calls"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e321_offline.py"), str(d)],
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
    res = {"schema": "cain42.e321.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E321_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"],
                      "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
