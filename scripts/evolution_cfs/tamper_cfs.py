#!/usr/bin/env python3
"""CFS tamper suite: semantic mutations are re-signed with the study key, so the manifest is
valid and only the verifier's recomputation can catch them."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/cfs"
VER = A / "verify_cfs_offline.py"
PRIV = Path("/root/.cain-cfs/cfs_signing_key.pem")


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
    man = json.loads((root / "CFS_MANIFEST.json").read_text())
    files = [root / n for n in man["files"]]
    man["files"] = {n: sha((root / n).read_bytes()) for n in man["files"]}
    man["merkle_root"] = merkle(files)
    key = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man["signature"] = key.sign(canon(man)).hex()
    (root / "CFS_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(root, name):
    return json.loads((root / name).read_text())


def store(root, name, obj):
    (root / name).write_text(json.dumps(obj, indent=1))


def mutate(root, fn):
    rep = load(root, "CFS_RUN_REPORT.json")
    fn(rep)
    store(root, "CFS_RUN_REPORT.json", rep)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="cfs-tamper-"))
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

    case("verdict_flip", lambda w: mutate(w, lambda r: r.__setitem__("verdict", "NOT_SUPPORTED")))
    case("h1_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H1_heldout_calibration"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("forecast_regret", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["arms"]["forecast"].__setitem__("regret_mean", 0.001)))
    case("screen_regret", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["arms"]["screen"].__setitem__("regret_mean", 0.5)))
    case("brier", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["arms"]["forecast"].__setitem__("brier_mean", 0.2)))
    case("ece", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["arms"]["forecast"].__setitem__("ece_mean", 0.5)))
    case("poison_regret", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["arms"]["poison_trust"].__setitem__("regret_mean", 0.01)))
    case("poison_rate", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["arms"]["poison_trust"].__setitem__("poison_promoted_rate", 0.0)))
    case("rejected_count", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["arms"]["poison_verified"].__setitem__("forgeries_rejected", 0)))
    case("row_promoted", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["worlds"]["forecast"][0].__setitem__("promoted", 999)))
    case("row_runs", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["worlds"]["uniform"][3].__setitem__("runs", 241)))
    case("memory_entry", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["memory"]["entries"][0]["value"].__setitem__("success", 1 - r["scenarios"]["salt1"]["memory"]["entries"][0]["value"]["success"])))
    case("replay_flag", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["memory"].__setitem__("replay_equal", False)))
    case("tenant_flag", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["memory"].__setitem__("tenant_visible", 5)))
    case("pids", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["memory"].__setitem__("distinct_pids", 1)))
    case("salt_swapped", lambda w: store(w, "SALTS.json", dict(load(w, "SALTS.json"), salt1=load(w, "SALTS.json")["salt2"])))
    case("manifest_merkle", lambda w: (lambda m: ((m.__setitem__("merkle_root", "0" * 64)),
                                                  (w / "CFS_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                  (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "CFS_MANIFEST.json")), reseal_after=False)
    case("manifest_signature", lambda w: (lambda m: ((m.__setitem__("signature", "0" * 128)),
                                                     (w / "CFS_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                     (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "CFS_MANIFEST.json")), reseal_after=False)

    out = {"schema": "cain42.cfs.tamper.v1", "count": len(cases),
           "rejected": sum(1 for c in cases if c["rejected"]), "cases": cases}
    (A / "CFS_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: out[k] for k in ("count", "rejected")}, indent=1))
    for c in cases:
        if not c["rejected"]:
            print("NOT REJECTED:", c["name"])
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
