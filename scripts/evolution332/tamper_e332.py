#!/usr/bin/env python3
"""E332 tamper suite: mutations that are rejected, including re-signed semantic ones."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e332"
B = A / "bundle"
PRIV = Path("/root/.cain-e332")
WORK = Path("/tmp/e332-tamper")
EX = {"E332_MANIFEST.json", "E332_SIGNED_BODY.json", "E332_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E332_OMEGA_SEAL.json", "E332_TAMPER_RESULTS.json",
      "E332_ACCEPTANCE_REGISTRY.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e332_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E332_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E332_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E332_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def wrong_coh(r):
    return next(x for x in r["sets"]["primary"]["rows"]
                if x["panel"].startswith("COHERENT2") and x["arms"]["NONE"]["false_accept"])


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E332_FINAL_REPORT.md", "a").write("\nTampered.\n")
    elif name == "add_source":
        (d / "automata.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E332_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E332_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name == "chain":
        q = d / "checkpoints/claim_chain.json"
        c = json.loads(q.read_text())
        c["head"] = "0" * 64
        q.write_text(json.dumps(c))
    elif name == "chain_mid":
        q = d / "checkpoints/claim_chain.json"
        c = json.loads(q.read_text())
        c["mid"] = "0" * 64
        q.write_text(json.dumps(c))
    elif name == "signature":
        for fn in ("E332_MANIFEST.json", "MANIFEST.json"):
            m = json.loads((d / fn).read_text())
            sig = m["signature"]
            m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
            (d / fn).write_text(json.dumps(m))
    elif name == "prereg":
        q = json.loads((d / "E332_PREREGISTRATION.json").read_text())
        q["limits"].append("tampered")
        (d / "E332_PREREGISTRATION.json").write_text(json.dumps(q))
    elif name == "verdict_flip":
        r = json.loads((d / "E332_RUN_REPORT.json").read_text())
        r["verdict"] = ("NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED"
                        else "SEQUENTIAL_CERTIFICATE_SOUNDNESS_SUPPORTED")
        (d / "E332_RUN_REPORT.json").write_text(json.dumps(r))
        m = json.loads((d / "E332_MANIFEST.json").read_text())
        m["label"] = r["verdict"]
        (d / "E332_MANIFEST.json").write_text(json.dumps(m))
    elif name == "counts":
        r = json.loads((d / "E332_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["coherent_cert_half_false"] = 0
        (d / "E332_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "arm_result":
        r = json.loads((d / "E332_RUN_REPORT.json").read_text())
        w = wrong_coh(r)
        w["arms"]["CERT"] = {"accepted": w["arms"]["NONE"]["accepted"],
                             "audit_queries": w["arms"]["NONE"]["audit_queries"],
                             "hit_corruption": False, "correct": False,
                             "false_accept": True, "false_refusal": False}
        (d / "E332_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "cert_witness":
        r = json.loads((d / "E332_RUN_REPORT.json").read_text())
        wrong_coh(r)["cert_touches_corruption"] = False
        (d / "E332_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "eq_decoy":
        r = json.loads((d / "E332_RUN_REPORT.json").read_text())
        wrong_coh(r)["eq_decoy"] = False
        (d / "E332_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "drop_row":
        r = json.loads((d / "E332_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["rows"].pop()
        (d / "E332_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "headline":
        for fn in ("E332_MANIFEST.json", "MANIFEST.json"):
            m = json.loads((d / fn).read_text())
            m["headline"]["cert_false_accepts"] = 12
            (d / fn).write_text(json.dumps(m))
    elif name == "model_calls":
        r = json.loads((d / "E332_RUN_REPORT.json").read_text())
        r["resources"]["model_calls"] = 5
        (d / "E332_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "external_review":
        q = json.loads((d / "E332_EXTERNAL_REVIEW_STATUS.json").read_text())
        q["status"] = "OBTAINED"
        (d / "E332_EXTERNAL_REVIEW_STATUS.json").write_text(json.dumps(q))
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "counts", "arm_result", "cert_witness", "eq_decoy", "drop_row",
          "headline", "model_calls", "external_review"}
CASES = ["final_report_text", "add_source", "salt", "chain", "chain_mid", "signature", "prereg",
         "verdict_flip", "counts", "arm_result", "cert_witness", "eq_decoy", "drop_row",
         "headline", "model_calls", "external_review"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e332_offline.py"), str(d)],
                           capture_output=True, text=True)
        rej = r.returncode != 0
        first = ""
        try:
            txt = r.stdout
            j = json.loads(txt[txt.find("{"):txt.rfind("}") + 1])
            first = (j.get("failed") or [{}])[0].get("check", "")
        except Exception:
            pass
        out.append({"case": name, "signed": name in SIGNED, "rejected": rej,
                    "first_failed_check": first, "returncode": r.returncode})
        print(name, "rejected" if rej else "ACCEPTED (BAD)", first, flush=True)
    res = {"schema": "cain42.e332.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E332_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": res["rejected"], "count": res["count"]}))


if __name__ == "__main__":
    main()
