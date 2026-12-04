#!/usr/bin/env python3
"""E333 tamper suite: mutations that are rejected, including re-signed semantic ones."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e333"
B = A / "bundle"
PRIV = Path("/root/.cain-e333")
WORK = Path("/tmp/e333-tamper")
EX = {"E333_MANIFEST.json", "E333_SIGNED_BODY.json", "E333_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E333_OMEGA_SEAL.json", "E333_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e333_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E333_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E333_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E333_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def decoy(r):
    return next(x for x in r["sets"]["primary"]["rows"] if x["panel"] == "COHERENT2_A")


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E333_FINAL_REPORT.md", "a").write("\nTampered.\n")
    elif name == "add_source":
        (d / "certificates.py").write_text("print('source leak')\n")
    elif name == "salt":
        s = json.loads((d / "E333_SALT_REVEALED.json").read_text())
        s["salts"]["primary"] = "00" * 32
        (d / "E333_SALT_REVEALED.json").write_text(json.dumps(s))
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
        for fn in ("E333_MANIFEST.json", "MANIFEST.json"):
            m = json.loads((d / fn).read_text())
            sig = m["signature"]
            m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
            (d / fn).write_text(json.dumps(m))
    elif name == "prereg":
        q = json.loads((d / "E333_PREREGISTRATION.json").read_text())
        q["limits"].append("tampered")
        (d / "E333_PREREGISTRATION.json").write_text(json.dumps(q))
    elif name == "verdict_flip":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        r["verdict"] = ("NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED"
                        else "TRANSITION_CLOSURE_CERTIFICATE_SUPPORTED")
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
        for fn in ("E333_MANIFEST.json", "MANIFEST.json"):
            m = json.loads((d / fn).read_text())
            m["label"] = r["verdict"]
            (d / fn).write_text(json.dumps(m))
    elif name == "counts":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["summary"]["state_only_false"] = 0
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "closed_false":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        w = decoy(r)
        w["arms"]["CLOSED"]["accepted"] = True
        w["arms"]["CLOSED"]["false_accept"] = True
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "onerow_held_out":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        for w in r["sets"]["primary"]["rows"]:
            if w["panel"] == "COHERENT2_B":
                w["arms"]["ONEROW"]["accepted"] = False
                w["arms"]["ONEROW"]["false_accept"] = False
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "onerow_two_rows":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        w = decoy(r)
        w["onerow"] = w["onerow"] + (w["onerow"] or [""])
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "coverage_mask":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        w = next(x for x in r["sets"]["primary"]["rows"] if x["panel"] == "HONEST3")
        w["coverage_masks"][0]["mask"] = 0
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "coverage_digest":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        w = next(x for x in r["sets"]["primary"]["rows"] if x["panel"] == "HONEST3")
        w["coverage"]["mask_sha256"] = "0" * 64
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "drop_row":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        r["sets"]["primary"]["rows"].pop()
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "headline":
        for fn in ("E333_MANIFEST.json", "MANIFEST.json"):
            m = json.loads((d / fn).read_text())
            m["headline"]["closed_false_accepts"] = 5
            (d / fn).write_text(json.dumps(m))
    elif name == "model_calls":
        r = json.loads((d / "E333_RUN_REPORT.json").read_text())
        r["resources"]["model_calls"] = 3
        (d / "E333_RUN_REPORT.json").write_text(json.dumps(r))
    elif name == "external_review":
        q = json.loads((d / "E333_EXTERNAL_REVIEW_STATUS.json").read_text())
        q["status"] = "OBTAINED"
        (d / "E333_EXTERNAL_REVIEW_STATUS.json").write_text(json.dumps(q))
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "counts", "closed_false", "onerow_held_out", "onerow_two_rows",
          "coverage_mask", "coverage_digest", "drop_row", "headline", "model_calls", "external_review"}
CASES = ["final_report_text", "add_source", "salt", "chain", "chain_mid", "signature", "prereg",
         "verdict_flip", "counts", "closed_false", "onerow_held_out", "onerow_two_rows",
         "coverage_mask", "coverage_digest", "drop_row", "headline", "model_calls", "external_review"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e333_offline.py"), str(d)],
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
    res = {"schema": "cain42.e333.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E333_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": res["rejected"], "count": res["count"]}))


if __name__ == "__main__":
    main()
