#!/usr/bin/env python3
"""E281 tamper suite: unsigned and re-signed semantic mutations must be rejected by the offline verifier."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e281"
B = A / "bundle"
PRIV = Path("/root/.cain-e281")
WORK = Path("/tmp/e281-tamper")
EX = {"E281_MANIFEST.json", "MANIFEST.json", "E281_SIGNED_BODY.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E281_OMEGA_SEAL.json", "E281_VERIFICATION_RESULTS.json", "E281_TAMPER_RESULTS.json"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    if not leaves:
        return sha(b"")
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0]


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e281_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E281_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E281_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E281_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rows(d):
    return [json.loads(x) for x in (d / "E281_ROWS.jsonl").read_text().splitlines() if x.strip()]


def write_rows(d, rs):
    (d / "E281_ROWS.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rs))


def mutate(d, name):
    if name == "final_report_text":
        with (d / "E281_FINAL_REPORT.md").open("a") as f:
            f.write("\nTampered claim: all false accepts were zero because we say so.\n")
    elif name == "add_source":
        (d / "learner.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E281_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E281_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "prereg":
        p = json.loads((d / "E281_PREREGISTRATION.json").read_text())
        p["hypotheses"]["H4_no_false_accept"] = "accepted_false <= 10"
        (d / "E281_PREREGISTRATION.json").write_text(json.dumps(p))
    elif name == "manifest_signature":
        m = json.loads((d / "E281_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E281_MANIFEST.json").write_text(json.dumps(m))
    elif name == "verdict_flip":
        r = json.loads((d / "E281_RUN_REPORT.json").read_text())
        r["verdict"] = "NOT_SUPPORTED"
        (d / "E281_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E281_MANIFEST.json").read_text())
        m["label"] = r["verdict"]
        (d / "E281_MANIFEST.json").write_text(json.dumps(m))
    elif name == "row_claim_flip":
        rs = rows(d)
        rs[0]["claim_correct"] = not rs[0]["claim_correct"]
        write_rows(d, rs)
    elif name == "row_accepted_false":
        rs = rows(d)
        rs[0]["accepted_false_indep"] = True
        write_rows(d, rs)
    elif name == "row_removed":
        rs = rows(d)
        write_rows(d, rs[1:])
    elif name == "row_duplicated":
        rs = rows(d)
        write_rows(d, rs + [rs[0]])
    elif name == "hypothesis_verdict":
        r = json.loads((d / "E281_RUN_REPORT.json").read_text())
        r["hypotheses"]["H1_single_lone_liar_collapses"]["verdict"] = "NOT_SUPPORTED"
        (d / "E281_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "summary_mean":
        r = json.loads((d / "E281_RUN_REPORT.json").read_text())
        r["summary"]["primary"]["one_random|majority|active"]["mean_labels_all"] -= 2
        (d / "E281_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "false_accepts_object":
        r = json.loads((d / "E281_RUN_REPORT.json").read_text())
        r["false_accepts"]["independent"] = 7
        (d / "E281_RUN_REPORT.json").write_text(json.dumps(r))
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "row_claim_flip", "row_accepted_false", "row_removed", "row_duplicated",
          "hypothesis_verdict", "summary_mean", "false_accepts_object"}
CASES = ["final_report_text", "add_source", "salt", "prereg", "manifest_signature",
         "verdict_flip", "row_claim_flip", "row_accepted_false", "row_removed", "row_duplicated",
         "hypothesis_verdict", "summary_mean", "false_accepts_object"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e281_offline.py"), str(d)],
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
    res = {"schema": "cain42.e281.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E281_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"],
                      "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
