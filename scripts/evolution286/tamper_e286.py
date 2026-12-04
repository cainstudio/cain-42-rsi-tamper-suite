#!/usr/bin/env python3
"""E286 tamper suite: unsigned and re-signed semantic mutations must be rejected."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e286"
B = A / "bundle"
PRIV = Path("/root/.cain-e286")
WORK = Path("/tmp/e286-tamper")
EX = {"E286_MANIFEST.json", "E286_SIGNED_BODY.json", "E286_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E286_OMEGA_SEAL.json", "E286_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e286_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E286_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E286_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E286_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def mutate(d, name):
    if name == "final_report_text":
        with (d / "E286_FINAL_REPORT.md").open("a") as f:
            f.write("\nTampered claim.\n")
    elif name == "add_source":
        (d / "learner.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E286_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E286_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "checkpoint_scores":
        with (d / "checkpoints/gen0/scores.json").open("a") as f:
            f.write(" ")
    elif name == "manifest_signature":
        m = json.loads((d / "E286_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E286_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        p = json.loads((d / "E286_PREREGISTRATION.json").read_text())
        p["limits"].append("tampered")
        (d / "E286_PREREGISTRATION.json").write_text(json.dumps(p))
    elif name == "correction":
        c = json.loads((d / "E286_ANALYSIS_CORRECTION.json").read_text())
        c["raw_rows_changed"] = True
        (d / "E286_ANALYSIS_CORRECTION.json").write_text(json.dumps(c))
    elif name == "verdict_flip":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        r["verdict"] = "NOT_SUPPORTED"
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E286_MANIFEST.json").read_text())
        m["label"] = r["verdict"]
        (d / "E286_MANIFEST.json").write_text(json.dumps(m))
    elif name == "false_accepts":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["r20"]["false_accept"] = 0
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h1_verdict":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        r["hypotheses"]["H1_r160_no_false"]["verdict"] = "NOT_SUPPORTED"
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "accepted_correct":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["one_random|r160"]["accepted_correct"] += 1
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "audit_labels":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["r120"]["mean_audit_labels"] -= 1
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h3_violations":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        r["hypotheses"]["H3_full_protocol"]["violations"] = 1
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "full_row":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        row = next(x for x in r["sets"]["primary"]["rows"] if x["policy"] == "full")
        row["accepted_correct"] = not row["accepted_correct"]
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "episode_n":
        r = json.loads((d / "E286_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["r20"]["n"] = 143
        (d / "E286_RUN_REPORT.json").write_text(json.dumps(r))
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "false_accepts", "h1_verdict", "accepted_correct", "audit_labels",
          "h3_violations", "full_row", "episode_n"}
CASES = ["final_report_text", "add_source", "salt", "checkpoint_scores", "manifest_signature", "prereg",
         "correction", "verdict_flip", "false_accepts", "h1_verdict", "accepted_correct", "audit_labels",
         "h3_violations", "full_row", "episode_n"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e286_offline.py"), str(d)],
                           capture_output=True, text=True)
        rejected = r.returncode != 0
        first = ""
        try:
            j = json.loads((r.stdout.strip().splitlines() or [""])[-1])
            first = (j.get("failed") or [{}])[0].get("check", "")
        except Exception:
            pass
        out.append({"case": name, "signed": name in SIGNED, "rejected": rejected,
                    "first_failed_check": first, "returncode": r.returncode})
        print(name, "rejected" if rejected else "ACCEPTED (BAD)", first, flush=True)
    res = {"schema": "cain42.e286.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E286_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"], "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
