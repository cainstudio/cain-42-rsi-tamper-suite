#!/usr/bin/env python3
"""E275 tamper suite: unsigned and re-signed semantic mutations must be rejected."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e275"
B = A / "bundle"
PRIV = Path("/root/.cain-e275")
WORK = Path("/tmp/e275-tamper")
EX = {"E275_MANIFEST.json", "E275_SIGNED_BODY.json", "E275_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E275_OMEGA_SEAL.json", "E275_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e275_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E275_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E275_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E275_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def mutate(d, name):
    if name == "final_report_text":
        with (d / "E275_FINAL_REPORT.md").open("a") as f:
            f.write("\nTampered claim.\n")
    elif name == "add_source":
        (d / "model.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E275_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E275_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "checkpoint_scores":
        with (d / "checkpoints/gen0/scores.json").open("a") as f:
            f.write(" ")
    elif name == "manifest_signature":
        m = json.loads((d / "E275_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E275_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        p = json.loads((d / "E275_PREREGISTRATION.json").read_text())
        p["limits"].append("tampered")
        (d / "E275_PREREGISTRATION.json").write_text(json.dumps(p))
    elif name == "verdict_flip":
        r = json.loads((d / "E275_RUN_REPORT.json").read_text())
        r["verdict"] = "MODEL_PRIOR_ACTIVE_SUPPORTED"
        (d / "E275_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E275_MANIFEST.json").read_text())
        m["label"] = r["verdict"]
        (d / "E275_MANIFEST.json").write_text(json.dumps(m))
    elif name == "hybrid_count":
        r = json.loads((d / "E275_ROWS.json").read_text())
        r["primary"][0]["hybrid"]["identified"] = not r["primary"][0]["hybrid"]["identified"]
        (d / "E275_ROWS.json").write_text(json.dumps(r))
    elif name == "hybrid_mean":
        r = json.loads((d / "E275_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["hybrid_mean"] -= 1
        (d / "E275_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h1_verdict":
        r = json.loads((d / "E275_RUN_REPORT.json").read_text())
        r["hypotheses"]["H1_model_accuracy"]["verdict"] = "SUPPORTED"
        (d / "E275_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "model_accuracy":
        r = json.loads((d / "E275_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["model_accuracy"] += 0.05
        (d / "E275_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "budget_completed":
        r = json.loads((d / "E275_RUN_REPORT.json").read_text())
        r["budget"]["completed_requests"] = 100
        (d / "E275_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "ledger_spend":
        p = d / "E275_API_LEDGER.jsonl"
        lines = p.read_text().splitlines()
        for i, l in enumerate(lines):
            x = json.loads(l)
            if x.get("event") == "settle":
                x["usd"] = 0.001
                lines[i] = json.dumps(x)
                break
        p.write_text("\n".join(lines) + "\n")
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "hybrid_count", "hybrid_mean", "h1_verdict", "model_accuracy",
          "budget_completed", "ledger_spend"}
CASES = ["final_report_text", "add_source", "salt", "checkpoint_scores", "manifest_signature", "prereg",
         "verdict_flip", "hybrid_count", "hybrid_mean", "h1_verdict", "model_accuracy",
         "budget_completed", "ledger_spend"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e275_offline.py"), str(d)],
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
    res = {"schema": "cain42.e275.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E275_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"], "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
