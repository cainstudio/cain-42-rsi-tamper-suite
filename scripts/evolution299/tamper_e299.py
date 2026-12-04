#!/usr/bin/env python3
"""E299 tamper suite: every mutation must be rejected by the standalone verifier."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e299"
B = A / "bundle"
PRIV = Path("/root/.cain-e299")
WORK = Path("/tmp/e299-tamper")
EX = {"E299_MANIFEST.json", "E299_SIGNED_BODY.json", "E299_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E299_OMEGA_SEAL.json", "E299_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e299_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E299_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E299_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E299_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(d, n):
    return json.loads((d / n).read_text())


def dump(d, n, o):
    (d / n).write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E299_FINAL_REPORT.md", "a").write("\nTampered claim.\n")
    elif name == "add_source":
        (d / "pin.py").write_text("print('source leak')\n")
    elif name == "copy_world_source":
        (d / "world.py").write_text("# engine source\n")
    elif name == "salt":
        s = load(d, "E299_SALT_REVEALED.json")
        s["salts"]["primary"] = "00" * 32
        dump(d, "E299_SALT_REVEALED.json", s)
    elif name == "checkpoint_scores":
        open(d / "checkpoints/gen0/scores.json", "a").write(" ")
    elif name == "manifest_signature":
        m = load(d, "E299_MANIFEST.json")
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        dump(d, "E299_MANIFEST.json", m)
    elif name == "prereg":
        p = load(d, "E299_PREREGISTRATION.json")
        p["limits"].append("tampered")
        dump(d, "E299_PREREGISTRATION.json", p)
    elif name == "verdict_flip":
        r = load(d, "E299_RUN_REPORT.json")
        r["verdict"] = "BYZANTINE_TRUST_BOUNDARY_MAPPED" if r["verdict"] != "BYZANTINE_TRUST_BOUNDARY_MAPPED" else "NOT_SUPPORTED"
        dump(d, "E299_RUN_REPORT.json", r)
        m = load(d, "E299_MANIFEST.json")
        m["label"] = r["verdict"]
        dump(d, "E299_MANIFEST.json", m)
    elif name == "pin_false":
        r = load(d, "E299_RUN_REPORT.json")
        row = next(x for x in r["sets"]["primary"]["rows"] if x["arm"] == "PIN" and x["accepted_correct"])
        row["correct"] = False
        row["false_accept"] = True
        row["accepted_correct"] = False
        dump(d, "E299_RUN_REPORT.json", r)
    elif name == "h1_verdict":
        r = load(d, "E299_RUN_REPORT.json")
        r["hypotheses"]["H1_benign_label_sources"]["verdict"] = "NOT_SUPPORTED"
        dump(d, "E299_RUN_REPORT.json", r)
    elif name == "panel_summary":
        r = load(d, "E299_RUN_REPORT.json")
        r["sets"]["primary"]["summary"]["panel:two_coherent|PIN"]["false_accept"] = 0
        dump(d, "E299_RUN_REPORT.json", r)
    elif name == "coherent_hidden":
        r = load(d, "E299_RUN_REPORT.json")
        r["hypotheses"]["H3_coherent_collusion_defeats_label_only_verification"]["by_arm"]["PIN"]["false_accept"] = 0
        dump(d, "E299_RUN_REPORT.json", r)
    elif name == "claims_count":
        p = load(d, "E299_PREREGISTRATION.json")
        p["design"]["claims"] = 383
        dump(d, "E299_PREREGISTRATION.json", p)
    elif name == "drop_row":
        r = load(d, "E299_RUN_REPORT.json")
        r["sets"]["primary"]["rows"].pop()
        dump(d, "E299_RUN_REPORT.json", r)
    elif name == "headline_mismatch":
        m = load(d, "E299_MANIFEST.json")
        m["headline"]["pin_false"] = 0
        dump(d, "E299_MANIFEST.json", m)
    elif name == "external_faked":
        dump(d, "E299_EXTERNAL_REVIEW_STATUS.json", {"status": "OBTAINED", "reviewer": "someone"})
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "pin_false", "h1_verdict", "panel_summary", "coherent_hidden",
          "claims_count", "drop_row", "headline_mismatch"}
CASES = ["final_report_text", "add_source", "copy_world_source", "salt", "checkpoint_scores",
         "manifest_signature", "prereg", "verdict_flip", "pin_false", "h1_verdict", "panel_summary",
         "coherent_hidden", "claims_count", "drop_row", "headline_mismatch", "external_faked"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e299_offline.py"), str(d)],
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
    res = {"schema": "cain42.e299.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E299_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"],
                      "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
