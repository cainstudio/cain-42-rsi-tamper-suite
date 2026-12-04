#!/usr/bin/env python3
"""HALO tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/halo"
B = A / "bundle"
PRIV = Path("/root/.cain-halo/halo_signing_key.pem")
VER = "verify_halo_offline.py"
EX = {"HALO_MANIFEST.json", "HALO_SIGNED_BODY.json", "HALO_VERIFICATION_RESULTS.json",
      "HALO_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "HALO_OMEGA_SEAL.json", "HALO_PUBKEY.pem"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(ps):
    l = sorted(sha(p.read_bytes()) for p in ps)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def load_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(), password=None)


def resign(d, k):
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts)
    man = json.loads((d / "HALO_MANIFEST.json").read_text())
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs)
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "HALO_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def upd(path, fn):
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1))


def M():
    """(label, mutator) pairs. Each mutator edits files inside the temporary bundle."""
    return [
        ("verdict", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                  lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "HEDGED_ALIGNMENT_SUPPORTED"}))),
        ("h1_delta", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                   lambda r: r["hypotheses"]["H1_posterior_hedge_beats_commit"]["detail"]["salt1"].update({"hedge": r["hypotheses"]["H1_posterior_hedge_beats_commit"]["detail"]["salt1"]["hedge"] + 7}))),
        ("h2_count", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                   lambda r: r["hypotheses"]["H2_better_when_ambiguous"]["detail"].update({"ambiguous_missions": r["hypotheses"]["H2_better_when_ambiguous"]["detail"]["ambiguous_missions"] + 1}))),
        ("total", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                lambda r: r["measurements"]["salt2"]["HEDGE_GREEDY"].update({"total": r["measurements"]["salt2"]["HEDGE_GREEDY"]["total"] + 5}))),
        ("per_mission", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                      lambda r: r["measurements"]["salt1"]["HEDGE_GREEDY"]["per_mission"].__setitem__(0, r["measurements"]["salt1"]["HEDGE_GREEDY"]["per_mission"][0] + 3))),
        ("misalloc", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                   lambda r: r["measurements"]["salt1"]["COMMIT1"].update({"misalloc": round(r["measurements"]["salt1"]["COMMIT1"]["misalloc"] + 0.05, 6)}))),
        ("memory_entries", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                         lambda r: r["measurements"]["salt1"]["HEDGE_GREEDY"].update({"memory_entries": r["measurements"]["salt1"]["HEDGE_GREEDY"]["memory_entries"] + 1}))),
        ("probe_label", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                      lambda r: r["probe_labels"]["salt1"]["COMMIT1"][0].update({"ambiguous": not r["probe_labels"]["salt1"]["COMMIT1"][0]["ambiguous"]}))),
        ("row", lambda d: upd(d / "HALO_ROWS.json", lambda rows: rows[10].update({"y": not rows[10]["y"]}))),
        ("drop_row", lambda d: upd(d / "HALO_ROWS.json", lambda rows: rows.pop(100))),
        ("salt", lambda d: upd(d / "SALTS.json", lambda s: s.update({"salt1": s["salt1"][::-1]}))),
        ("h6_count", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                   lambda r: r["hypotheses"]["H6_threshold_robustness"]["detail"].update({"variants_beating_commit_on_both_salts": 1}))),
        ("reported_fraction", lambda d: upd(d / "HALO_RUN_REPORT.json",
                                            lambda r: r["hypotheses"]["H8_reported_context"]["detail"]["salt1"].update({"hedge_fraction_of_oracle": 0.99}))),
    ]


def main():
    k = load_key()
    base = Path(tempfile.mkdtemp(prefix="halo-tamper-"))
    results = []
    for label, mut in M():
        d = base / label
        shutil.copytree(B, d)
        mut(d)
        resign(d, k)
        p = subprocess.run([sys.executable, str(d / VER), str(d)], capture_output=True, text=True, timeout=900)
        rejected = p.returncode != 0
        results.append({"mutation": label, "rejected": rejected, "rc": p.returncode,
                        "tail": (p.stdout.strip().splitlines() or [""])[-1]})
    out = {"schema": "cain42.halo.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "results": results,
           "note": "every mutation was re-signed with the study key; only the auditor's recomputation can reject it"}
    (A / "HALO_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    (B / "HALO_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    shutil.rmtree(base, ignore_errors=True)
    print(json.dumps({"rejected": out["rejected"], "of": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
