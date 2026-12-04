#!/usr/bin/env python3
"""E323 tamper suite: every mutation must be rejected by the standalone verifier."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e323"
B = A / "bundle"
PRIV = Path("/root/.cain-e323")
WORK = Path("/tmp/e323-tamper")
EX = {"E323_MANIFEST.json", "E323_SIGNED_BODY.json", "E323_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E323_OMEGA_SEAL.json", "E323_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e323_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E323_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E323_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E323_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(d, n):
    return json.loads((d / n).read_text())


def dump(d, n, o):
    (d / n).write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_text":
        open(d / "E323_FINAL_REPORT.md", "a").write("\nTampered claim.\n")
    elif name == "add_source":
        (d / "attest.py").write_text("print('source leak')\n")
    elif name == "manifest_signature":
        m = load(d, "E323_MANIFEST.json")
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        dump(d, "E323_MANIFEST.json", m)
    elif name == "prereg":
        p = load(d, "E323_PREREGISTRATION.json")
        p["limits"].append("tampered")
        dump(d, "E323_PREREGISTRATION.json", p)
    elif name == "drop_page":
        a = load(d, "E323_SURFACE_ATTESTATION.json")
        a["rows"][0]["page_hf"] = False
        dump(d, "E323_SURFACE_ATTESTATION.json", a)
    elif name == "bad_seal":
        a = load(d, "E323_SURFACE_ATTESTATION.json")
        a["rows"][0]["claim_seal"] = "OMEGA-000000000"
        dump(d, "E323_SURFACE_ATTESTATION.json", a)
    elif name == "swap_order":
        a = load(d, "E323_SURFACE_ATTESTATION.json")
        # make every homepage order match generated_at while leaving H3 NOT_SUPPORTED:
        # the recomputed order becomes true, so the recorded verdict no longer follows
        order = sorted(a["rows"], key=lambda r: r["generated_at"] or "", reverse=True)
        for home in ("cainstudio", "mcpgate", "clawx", "huggingface"):
            for i, r in enumerate(order):
                r["positions"][home] = i
        dump(d, "E323_SURFACE_ATTESTATION.json", a)
    elif name == "meta_index":
        a = load(d, "E323_SURFACE_ATTESTATION.json")
        a["meta"]["index_identical"] = False
        dump(d, "E323_SURFACE_ATTESTATION.json", a)
    elif name == "inj_false":
        a = load(d, "E323_SURFACE_ATTESTATION.json")
        a["hypotheses"]["H7_injected_defects"] = "NOT_SUPPORTED"
        dump(d, "E323_SURFACE_ATTESTATION.json", a)
    elif name == "counts":
        a = load(d, "E323_SURFACE_ATTESTATION.json")
        a["counts"]["claims"] = 16
        dump(d, "E323_SURFACE_ATTESTATION.json", a)
    elif name == "drop_row":
        a = load(d, "E323_SURFACE_ATTESTATION.json")
        a["rows"].pop()
        dump(d, "E323_SURFACE_ATTESTATION.json", a)
    elif name == "verdict_flip":
        r = load(d, "E323_RUN_REPORT.json")
        r["verdict"] = "SURFACE_INTEGRITY_ATTESTED" if r["verdict"] != "SURFACE_INTEGRITY_ATTESTED" else "DEFECTS_FOUND"
        dump(d, "E323_RUN_REPORT.json", r)
        m = load(d, "E323_MANIFEST.json")
        m["label"] = r["verdict"]
        dump(d, "E323_MANIFEST.json", m)
    elif name == "headline":
        m = load(d, "E323_MANIFEST.json")
        m["headline"]["order_ok"] = True
        dump(d, "E323_MANIFEST.json", m)
    elif name == "external_faked":
        dump(d, "E323_EXTERNAL_REVIEW_STATUS.json", {"status": "OBTAINED", "reviewer": "someone"})
    else:
        raise ValueError(name)


SIGNED = {"verdict_flip", "drop_page", "bad_seal", "swap_order", "meta_index", "inj_false", "counts",
          "drop_row", "headline"}
CASES = ["final_report_text", "add_source", "manifest_signature", "prereg", "drop_page", "bad_seal",
         "swap_order", "meta_index", "inj_false", "counts", "drop_row", "verdict_flip", "headline",
         "external_faked"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e323_offline.py"), str(d)],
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
    res = {"schema": "cain42.e323.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E323_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"],
                      "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
