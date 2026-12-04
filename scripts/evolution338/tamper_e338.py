#!/usr/bin/env python3
"""E338 tamper suite: unsigned edits and re-signed semantic mutations."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e338"
SRC = A / "bundle"
PRIV = Path("/root/.cain-e338")
EX = {"E338_MANIFEST.json", "E338_SIGNED_BODY.json", "E338_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E338_OMEGA_SEAL.json",
      "E338_TAMPER_RESULTS.json"}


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


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e338_signing_key.pem").read_bytes(),
                                           password=None)
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in EX
                   and "__pycache__" not in p.parts)
    man = json.loads((d / "E338_MANIFEST.json").read_text())
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    body = {k: v for k, v in man.items() if k != "signature"}
    man["signature"] = k.sign(canon(body)).hex()
    (d / "E338_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(d, n):
    return json.loads((d / n).read_text())


def save(d, n, o):
    (d / n).write_text(json.dumps(o, indent=1))


def main():
    if not SRC.exists():
        print(json.dumps({"error": "bundle missing"}))
        return 2
    out = []

    def run(name, mutate, resigned=False):
        with tempfile.TemporaryDirectory(prefix="e338-tamper-") as td:
            d = Path(td) / "b"
            shutil.copytree(SRC, d)
            mutate(d)
            if resigned:
                resign(d)
            r = subprocess.run([sys.executable, "-I", str(d / "verify_e338_offline.py"), str(d)],
                               capture_output=True, text=True)
            out.append({"fixture": name, "resigned": resigned, "exit": r.returncode,
                        "rejected": r.returncode != 0,
                        "detail": (r.stdout + r.stderr).strip()[-200:]})

    run("edit_public_summary", lambda d: (d / "E338_PUBLIC_SUMMARY.md").write_text("better\n"))
    run("edit_run_detection", lambda d: (lambda o: (o["summary"]["detection"].__setitem__("G16_6", 1.0),
                                                    save(d, "E338_RUN_REPORT.json", o)))(
        load(d, "E338_RUN_REPORT.json")))
    run("edit_manifest_label", lambda d: (lambda o: (o.__setitem__("label", "SUPPORTED"),
                                                     save(d, "E338_MANIFEST.json", o)))(
        load(d, "E338_MANIFEST.json")))
    run("edit_merkle_file", lambda d: (d / "MERKLE_ROOT.txt").write_text("0" * 64 + "\n"))
    run("delete_limits", lambda d: (d / "E338_LIMITATIONS.md").unlink())
    run("add_unlisted", lambda d: (d / "EXTRA.txt").write_text("x"))
    run("blank_signature", lambda d: (lambda o: (o.__setitem__("signature", ""),
                                                 save(d, "E338_MANIFEST.json", o)))(
        load(d, "E338_MANIFEST.json")))
    run("flip_signature_byte", lambda d: (lambda o: (o.__setitem__(
        "signature", ("00" if o["signature"][:2] != "00" else "01") + o["signature"][2:]),
        save(d, "E338_MANIFEST.json", o)))(load(d, "E338_MANIFEST.json")))

    run("resigned_verdict", lambda d: (lambda o: (o.__setitem__("verdict", "PARTIAL"),
                                                  save(d, "E338_RUN_REPORT.json", o)))(
        load(d, "E338_RUN_REPORT.json")), True)
    run("resigned_drop_rows", lambda d: (lambda o: (o["sets"]["primary"].__setitem__(
        "rows", o["sets"]["primary"]["rows"][:-1]), save(d, "E338_RUN_REPORT.json", o)))(
        load(d, "E338_RUN_REPORT.json")), True)
    run("resigned_h3_threshold", lambda d: (lambda o: (o["hypotheses"].__setitem__(
        "H3_group8x3_cheap_exact", "always"), save(d, "E338_PREREGISTRATION.json", o)))(
        load(d, "E338_PREREGISTRATION.json")), True)
    run("resigned_salt", lambda d: (lambda o: (o.__setitem__("primary", "00" * 32),
                                               save(d, "E338_SALT_REVEALED.json", o)))(
        load(d, "E338_SALT_REVEALED.json")), True)
    run("resigned_force_g16_accept", lambda d: (lambda o: ([r["arms"]["G16_6"].__setitem__("accept", True)
                                                            for r in o["sets"]["primary"]["rows"]
                                                            if r["accepted"] and not r["correct"]
                                                            and not r["arms"]["G16_6"]["accept"]],
                                                           save(d, "E338_RUN_REPORT.json", o)))(
        load(d, "E338_RUN_REPORT.json")), True)
    run("resigned_alias_rate", lambda d: (lambda o: ([r["alias_rate"].__setitem__("8", 1.0)
                                                     for r in o["sets"]["primary"]["rows"]
                                                     if r["accepted"] and not r["correct"]],
                                                    o["hypotheses"]["H4_independence_model"].__setitem__(
                                                        "predicted_detection", 0.0),
                                                    save(d, "E338_RUN_REPORT.json", o)))(
        load(d, "E338_RUN_REPORT.json")), True)
    run("resigned_drop_deviation", lambda d: save(d, "E338_DEVIATIONS.json", {"deviations": []}), True)

    res = {"schema": "cain42.e338.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]), "fixtures": out}
    (A / "E338_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({k: res[k] for k in ("count", "rejected")}, indent=1))
    for x in out:
        if not x["rejected"]:
            print("NOT REJECTED:", x["fixture"])
    return 0 if res["rejected"] == res["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
