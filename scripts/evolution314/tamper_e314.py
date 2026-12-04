#!/usr/bin/env python3
"""E314 tamper suite: every mutation must be rejected by the standalone verifier."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e314"
B = A / "bundle"
PRIV = Path("/root/.cain-e314")
WORK = Path("/tmp/e314-tamper")
EX = {"E314_MANIFEST.json", "E314_SIGNED_BODY.json", "E314_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E314_OMEGA_SEAL.json", "E314_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e314_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E314_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E314_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E314_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(d, n):
    return json.loads((d / n).read_text())


def dump(d, n, o):
    (d / n).write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E314_FINAL_REPORT.md", "a").write("\nTampered claim.\n")
    elif name == "add_source":
        (d / "pin.py").write_text("print('source leak')\n")
    elif name == "copy_world_source":
        (d / "world.py").write_text("# engine source\n")
    elif name == "salt":
        s = load(d, "E314_SALT_REVEALED.json")
        s["salts"]["primary"] = "00" * 32
        dump(d, "E314_SALT_REVEALED.json", s)
    elif name == "checkpoint_scores":
        open(d / "checkpoints/gen0/scores.json", "a").write(" ")
    elif name == "manifest_signature":
        m = load(d, "E314_MANIFEST.json")
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        dump(d, "E314_MANIFEST.json", m)
    elif name == "prereg":
        p = load(d, "E314_PREREGISTRATION.json")
        p["limits"].append("tampered")
        dump(d, "E314_PREREGISTRATION.json", p)
    elif name == "verdict_flip":
        r = load(d, "E314_RUN_REPORT.json")
        r["verdict"] = "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "UNANIMOUS_PATH_VERIFIED"
        dump(d, "E314_RUN_REPORT.json", r)
        m = load(d, "E314_MANIFEST.json")
        m["label"] = r["verdict"]
        dump(d, "E314_MANIFEST.json", m)
    elif name == "verify_flip":
        r = load(d, "E314_RUN_REPORT.json")
        row = next(x for x in r["sets"]["primary"]["rows"] if x["condition"] == "U" and x["arm"] == "VERIFY" and not x["accepted"])
        row["verified"] = True
        dump(d, "E314_RUN_REPORT.json", r)
    elif name == "esc_false":
        r = load(d, "E314_RUN_REPORT.json")
        row = next(x for x in r["sets"]["primary"]["rows"] if x["arm"] == "VERIFY_ESC" and x["accepted_correct"])
        row["correct"] = False
        row["false_accept"] = True
        row["accepted_correct"] = False
        dump(d, "E314_RUN_REPORT.json", r)
    elif name == "trace_tamper":
        r = load(d, "E314_RUN_REPORT.json")
        row = next(x for x in r["sets"]["primary"]["rows"] if x["arm"] == "VERIFY_ESC" and x["trace"])
        row["trace"][0]["p4"] = 1 - row["trace"][0]["p4"]
        dump(d, "E314_RUN_REPORT.json", r)
    elif name == "h1_verdict":
        r = load(d, "E314_RUN_REPORT.json")
        r["hypotheses"]["H1_verify_safety"]["verdict"] = "NOT_SUPPORTED"
        dump(d, "E314_RUN_REPORT.json", r)
    elif name == "summary":
        r = load(d, "E314_RUN_REPORT.json")
        r["sets"]["primary"]["summary"]["U|VERIFY"]["abstain"] = 0
        dump(d, "E314_RUN_REPORT.json", r)
    elif name == "claims_count":
        p = load(d, "E314_PREREGISTRATION.json")
        p["design"]["cells"] = 159
        dump(d, "E314_PREREGISTRATION.json", p)
    elif name == "drop_row":
        r = load(d, "E314_RUN_REPORT.json")
        r["sets"]["primary"]["rows"].pop()
        dump(d, "E314_RUN_REPORT.json", r)
    elif name == "headline_mismatch":
        m = load(d, "E314_MANIFEST.json")
        m["headline"]["esc_u_correct"] = 0
        dump(d, "E314_MANIFEST.json", m)
    elif name == "external_faked":
        dump(d, "E314_EXTERNAL_REVIEW_STATUS.json", {"status": "OBTAINED", "reviewer": "someone"})
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "verify_flip", "esc_false", "trace_tamper", "h1_verdict", "summary",
          "claims_count", "drop_row", "headline_mismatch"}
CASES = ["final_report_text", "add_source", "copy_world_source", "salt", "checkpoint_scores",
         "manifest_signature", "prereg", "verdict_flip", "verify_flip", "esc_false", "trace_tamper",
         "h1_verdict", "summary", "claims_count", "drop_row", "headline_mismatch", "external_faked"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e314_offline.py"), str(d)],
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
    res = {"schema": "cain42.e314.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E314_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"],
                      "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
