#!/usr/bin/env python3
"""E312 tamper suite: every mutation must be rejected by the standalone verifier."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e312"
B = A / "bundle"
PRIV = Path("/root/.cain-e312")
WORK = Path("/tmp/e312-tamper")
EX = {"E312_MANIFEST.json", "E312_SIGNED_BODY.json", "E312_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E312_OMEGA_SEAL.json",
      "E312_TAMPER_RESULTS.json", "E312_ACCEPTANCE_REGISTRY.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e312_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E312_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and
                   "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E312_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E312_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def cap(r):
    return next(q for q in r["sets"]["primary"]["rows"] if q["accepted"] and not q["correct"])


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E312_FINAL_REPORT.md", "a").write("\nTampered claim.\n")
    elif name == "add_source":
        (d / "budget.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E312_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E312_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "chain":
        p = d / "checkpoints/claim_chain.json"
        c = json.loads(p.read_text())
        c["head"] = "0" * 64
        p.write_text(json.dumps(c))
    elif name == "manifest_signature":
        m = json.loads((d / "E312_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E312_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        p = json.loads((d / "E312_PREREGISTRATION.json").read_text())
        p["limits"].append("tampered")
        (d / "E312_PREREGISTRATION.json").write_text(json.dumps(p))
    elif name == "deviation":
        v = json.loads((d / "E312_DEVIATIONS.json").read_text())
        v["deviations"][0]["design_unchanged"] = False
        (d / "E312_DEVIATIONS.json").write_text(json.dumps(v))
    elif name == "verdict_flip":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        r["verdict"] = ("NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED"
                        else "CORRUPTION_BUDGET_SUPPORTED")
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E312_MANIFEST.json").read_text())
        m["label"] = r["verdict"]
        (d / "E312_MANIFEST.json").write_text(json.dumps(m))
    elif name == "h1_verdict":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        r["hypotheses"]["H1_strategic_price_is_contamination"]["verdict"] = "NOT_SUPPORTED"
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "strategic":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        x = cap(r)
        x["strategic"][str(x["cert_in_D"])] = False
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "random_count":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        x = cap(r)
        x["random"][str(x["cert_in_D"])]["forges"] += 1
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "quorum_one":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        cap(r)["quorum_one"] = True
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "denial":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        cap(r)["denial_b1"] = True
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "cert_in_D":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        cap(r)["cert_in_D"] += 1
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "min_budget":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        x = cap(r)
        x["min_strategic_budget"] = 0
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "drop_row":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["rows"].pop()
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "label":
        m = json.loads((d / "E312_MANIFEST.json").read_text())
        m["label"] = ("NOT_SUPPORTED" if m["label"] != "NOT_SUPPORTED"
                      else "CORRUPTION_BUDGET_SUPPORTED")
        (d / "E312_MANIFEST.json").write_text(json.dumps(m))
    elif name == "finding":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        r["finding"]["mean_m"] = 0.0
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "model_calls":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        r["resources"]["model_calls"] = 5
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "decisions":
        r = json.loads((d / "E312_RUN_REPORT.json").read_text())
        r["resources"]["decisions"] = 1
        (d / "E312_RUN_REPORT.json").write_text(json.dumps(r))
    else:
        raise ValueError(name)


SIGNED = {"deviation", "verdict_flip", "h1_verdict", "strategic", "random_count", "quorum_one",
          "denial", "cert_in_D", "min_budget", "drop_row", "label", "finding", "model_calls",
          "decisions"}
CASES = ["final_report_text", "add_source", "salt", "chain", "manifest_signature", "prereg",
         "deviation", "verdict_flip", "h1_verdict", "strategic", "random_count", "quorum_one",
         "denial", "cert_in_D", "min_budget", "drop_row", "label", "finding", "model_calls",
         "decisions"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e312_offline.py"), str(d)],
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
    res = {"schema": "cain42.e312.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E312_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": res["rejected"], "count": res["count"]}))


if __name__ == "__main__":
    main()
