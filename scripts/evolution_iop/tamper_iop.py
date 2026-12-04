#!/usr/bin/env python3
"""Tamper suite for IOP-1. Every mutation must make the standalone verifier fail.

Mutations 1-9 change a file without re-signing. Mutations 10-13 are semantic: the bundle manifest is
re-signed with the study key after the change, so only content-level recomputation can reject them.
"""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/iop/bundle"
PRIV = Path("/root/.cain-iop/iop_signing_key.pem")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(paths):
    layer = sorted(sha(p.read_bytes()) for p in paths)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha((layer[i] + layer[i + 1]).encode()) for i in range(0, len(layer), 2)]
    return layer[0]


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man = json.loads((d / "MANIFEST.json").read_text())
    man.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in
                {"MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "IOP_PUBKEY.pem"} and "__pycache__" not in x.parts)
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in fs}
    man["merkle_root"] = merkle(fs)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def run(d: Path) -> bool:
    p = subprocess.run([sys.executable, "-I", "verify_iop_offline.py", "."], cwd=d,
                       capture_output=True, text=True)
    return p.returncode == 0


def edit_json(path: Path, fn):
    o = json.loads(path.read_text()); fn(o); path.write_text(json.dumps(o, indent=1))


def main():
    cases = []

    def case(name, mutate, resign_after=False):
        d = Path(tempfile.mkdtemp(prefix="iop-tamper-"))
        shutil.copytree(B, d, dirs_exist_ok=True)
        mutate(d)
        if resign_after:
            resign(d)
        ok = run(d)
        cases.append({"case": name, "rejected": not ok, "resigned": resign_after})
        shutil.rmtree(d)

    def verdict(d):
        edit_json(d / "IOP_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))
    case("verdict_flip", verdict)

    def hyp(d):
        edit_json(d / "IOP_RUN_REPORT.json",
                  lambda o: o["hypotheses"]["H4_limitation_detected_and_mechanism_constructed"].__setitem__("verdict", "NOT_SUPPORTED"))
    case("hypothesis_flip", hyp)

    def pred(d):
        rep = json.loads((d / "IOP_RUN_REPORT.json").read_text())
        s = next(iter(rep["by_salt"]))
        row = rep["by_salt"][s]["by_generation"]["3"]["rows"][0]
        i = 10
        row["pred"] = row["pred"][:i] + ("1" if row["pred"][i] == "0" else "0") + row["pred"][i + 1:]
        (d / "IOP_RUN_REPORT.json").write_text(json.dumps(rep, indent=1))
    case("prediction_bit_flip", pred)

    def reg(d):
        s = json.loads((d / "SALTS.revealed.json").read_text())["salts"]
        p = next(d.glob(f"registry_{s['salt1']}.json"))
        edit_json(p, lambda o: o["entries"][0]["verification"].__setitem__("sealed_mean", 0.0))
    case("registry_claim_edit", reg)

    def sig(d):
        s = json.loads((d / "SALTS.revealed.json").read_text())["salts"]
        p = next(d.glob(f"registry_{s['salt2']}.json"))
        edit_json(p, lambda o: o.__setitem__("signature", "00" * 64))
    case("registry_bad_signature", sig)

    def drop(d):
        p = d / ("G3_" + json.loads((d / "SALTS.revealed.json").read_text())["salts"]["salt1"] + ".json"); p.unlink()
    case("file_removed", drop)

    def salt(d):
        edit_json(d / "SALTS.revealed.json", lambda o: o["salts"].__setitem__("salt1", "00" * 16))
    case("salt_changed", salt)

    def freeze(d):
        edit_json(d / "IOP_ENGINE_FREEZE.json", lambda o: o.__setitem__("preregistration_sha256", "0" * 64))
    case("freeze_prereg_hash", freeze)

    def man(d):
        edit_json(d / "MANIFEST.json", lambda o: o["files"].__setitem__("IOP_RUN_REPORT.json", "0" * 64))
    case("manifest_hash_edit", man)

    # semantic mutations, re-signed with the study key
    case("resigned_verdict_flip", verdict, True)
    case("resigned_hypothesis_flip", hyp, True)
    case("resigned_prediction_bit", pred, True)
    case("resigned_registry_claim", reg, True)

    rejected = sum(1 for c in cases if c["rejected"])
    out = {"schema": "cain42.iop.tamper.v1", "count": len(cases), "rejected": rejected, "cases": cases}
    (ROOT / "artifacts/iop/IOP_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": rejected, "count": len(cases),
                      "missed": [c["case"] for c in cases if not c["rejected"]]}, indent=1))


if __name__ == "__main__":
    main()
