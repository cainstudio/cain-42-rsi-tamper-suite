#!/usr/bin/env python3
"""E331 tamper suite."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e331"
B = A / "bundle"
PRIV = Path("/root/.cain-e331")
WORK = Path("/tmp/e331-tamper")
EX = {"E331_MANIFEST.json", "E331_SIGNED_BODY.json", "E331_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E331_OMEGA_SEAL.json", "E331_TAMPER_RESULTS.json",
      "E331_ACCEPTANCE_REGISTRY.json"}


def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e331_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E331_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E331_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E331_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def target(r):
    return next(q for q in r["sets"]["primary"]["rows"] if q["transfer"])


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E331_FINAL_REPORT.md", "a").write("\nTampered.\n")
    elif name == "add_source":
        (d / "transfer.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E331_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E331_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "chain":
        q = d / "checkpoints/claim_chain.json"
        c = json.loads(q.read_text()); c["head"] = "0" * 64; q.write_text(json.dumps(c))
    elif name == "manifest_signature":
        m = json.loads((d / "E331_MANIFEST.json").read_text())
        sig = m["signature"]; m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E331_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        q = json.loads((d / "E331_PREREGISTRATION.json").read_text())
        q["limits"].append("tampered")
        (d / "E331_PREREGISTRATION.json").write_text(json.dumps(q))
    elif name == "verdict_flip":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        r["verdict"] = ("NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "TRANSFER_FRAGILITY_CONFIRMED")
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E331_MANIFEST.json").read_text()); m["label"] = r["verdict"]
        m["headline"]["verdict"] = r["verdict"]
        (d / "E331_MANIFEST.json").write_text(json.dumps(m))
    elif name == "mean_arm":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        target(r)["transfer"]["arms"]["mean"] += 0.2
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "pool_p":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        target(r)["transfer"]["pool"]["p"][0] += 0.4
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "pool_dual":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        target(r)["transfer"]["pool"]["w"][0] += 0.4
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "pool_t":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        target(r)["transfer"]["pool"]["t"] += 0.1
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "drop_source":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        target(r)["transfer"]["sources"].pop()
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "drop_row":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["rows"].pop()
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h3_verdict":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        r["hypotheses"]["H3_robust_pooling_helps"]["verdict"] = "SUPPORTED"
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "h5_value":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        r["hypotheses"]["H5_concentration_predicts_fragility"]["spearman_concentration_gap"] -= 0.3
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "headline":
        m = json.loads((d / "E331_MANIFEST.json").read_text())
        m["headline"]["transfer_minus_uniform"] = 0.0
        (d / "E331_MANIFEST.json").write_text(json.dumps(m))
    elif name == "model_calls":
        r = json.loads((d / "E331_RUN_REPORT.json").read_text())
        r["resources"]["model_calls"] = 5
        (d / "E331_RUN_REPORT.json").write_text(json.dumps(r))
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "mean_arm", "pool_p", "pool_dual", "pool_t", "drop_source", "drop_row",
          "h3_verdict", "h5_value", "headline", "model_calls"}
CASES = ["final_report_text", "add_source", "salt", "chain", "manifest_signature", "prereg", "verdict_flip",
         "mean_arm", "pool_p", "pool_dual", "pool_t", "drop_source", "drop_row", "h3_verdict", "h5_value",
         "headline", "model_calls"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e331_offline.py"), str(d)],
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
    res = {"schema": "cain42.e331.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E331_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": res["rejected"], "count": res["count"]}))


if __name__ == "__main__":
    main()
