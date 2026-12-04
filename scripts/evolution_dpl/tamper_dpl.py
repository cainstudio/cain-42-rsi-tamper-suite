#!/usr/bin/env python3
"""DPL tamper suite: semantic mutations are re-signed with the study key, so the manifest stays valid
and only the auditor's recomputation can catch them."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/dpl"
VER = A / "verify_dpl_offline.py"
PRIV = Path("/root/.cain-dpl/dpl_signing_key.pem")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(files):
    l = sorted(sha(p.read_bytes()) for p in files)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def reseal(root: Path):
    from cryptography.hazmat.primitives import serialization
    man = json.loads((root / "DPL_MANIFEST.json").read_text())
    files = [root / n for n in man["files"]]
    man["files"] = {n: sha((root / n).read_bytes()) for n in man["files"]}
    man["merkle_root"] = merkle(files)
    key = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man["signature"] = key.sign(canon(man)).hex()
    (root / "DPL_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(root, name):
    return json.loads((root / name).read_text())


def store(root, name, obj):
    (root / name).write_text(json.dumps(obj, indent=1))


def mutate(root, fn):
    rep = load(root, "DPL_RUN_REPORT.json")
    fn(rep)
    store(root, "DPL_RUN_REPORT.json", rep)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="dpl-tamper-"))
    clean = tmp / "clean"
    shutil.copytree(A / "bundle", clean)
    cases = []

    def case(name, fn, reseal_after=True):
        work = tmp / name
        shutil.copytree(clean, work)
        fn(work)
        if reseal_after:
            reseal(work)
        p = subprocess.run([sys.executable, str(VER), str(work)], capture_output=True, text=True)
        cases.append({"name": name, "rejected": p.returncode != 0,
                      "detail": (p.stdout or p.stderr).strip().splitlines()[-1][:160]})
        shutil.rmtree(work, ignore_errors=True)

    # semantic mutations, re-signed: only recomputation can catch them
    case("verdict_flip", lambda w: mutate(w, lambda r: r.__setitem__("verdict", "NOT_SUPPORTED")))
    case("h1_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H1_single_winner_wastes_budget"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("h3_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H3_error_still_controlled"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("all_material", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["all"].__setitem__("mean_material", 0.5)))
    case("first_used", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["first"].__setitem__("blocks_used_mean", 160.0)))
    case("null_rate", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["all"].__setitem__("null_promotion_rate", 0.5)))
    case("heldout", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["all"].__setitem__("mean_heldout_effect", 0.001)))
    case("two_material", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["all"].__setitem__("campaigns_with_two_material", 0.1)))
    case("material_total", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["all"].__setitem__("material_total", 99999)))
    case("boundary_cutoff", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["boundary"]["cutoffs"].__setitem__(0, 10)))
    case("boundary_alpha", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["boundary"].__setitem__("alpha_achieved", 0.0001)))
    case("memory_entry", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["audit"]["raw"][0]["value"].__setitem__("successes", 999)))
    case("tamper_flag", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["audit"].__setitem__("tamper_detected", False)))
    case("salt_swapped", lambda w: store(w, "SALTS.json", dict(load(w, "SALTS.json"),
                                                               salt1=load(w, "SALTS.json")["salt2"])))
    # naive mutations: the manifest itself no longer matches
    case("manifest_merkle", lambda w: (lambda m: ((m.__setitem__("merkle_root", "0" * 64)),
                                                  (w / "DPL_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                  (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "DPL_MANIFEST.json")), reseal_after=False)
    case("manifest_signature", lambda w: (lambda m: ((m.__setitem__("signature", "0" * 128)),
                                                      (w / "DPL_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                      (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "DPL_MANIFEST.json")), reseal_after=False)

    out = {"schema": "cain42.dpl.tamper.v1", "count": len(cases),
           "rejected": sum(1 for c in cases if c["rejected"]), "cases": cases}
    (A / "DPL_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: out[k] for k in ("count", "rejected")}, indent=1))
    for c in cases:
        if not c["rejected"]:
            print("NOT REJECTED:", c["name"])
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
