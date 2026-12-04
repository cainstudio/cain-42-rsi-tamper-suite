#!/usr/bin/env python3
"""Tamper suite for IOP-2: every mutation must make the standalone verifier fail."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/iop2/bundle"
PRIV = Path("/root/.cain-iop2/iop2_signing_key.pem")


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


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man = json.loads((d / "MANIFEST.json").read_text()); man.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in
                {"MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "IOP2_PUBKEY.pem"} and "__pycache__" not in x.parts)
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in fs}
    man["merkle_root"] = merkle(fs)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def run(d):
    p = subprocess.run([sys.executable, "-I", "verify_iop2_offline.py", "."], cwd=d, capture_output=True, text=True)
    return p.returncode == 0


def edit(path, fn):
    o = json.loads(path.read_text()); fn(o); path.write_text(json.dumps(o, indent=1))


def main():
    cases = []

    def case(name, mutate, resign_after=False):
        d = Path(tempfile.mkdtemp(prefix="iop2-tamper-"))
        shutil.copytree(B, d, dirs_exist_ok=True)
        mutate(d)
        if resign_after:
            resign(d)
        ok = run(d)
        cases.append({"case": name, "rejected": not ok, "resigned": resign_after})
        shutil.rmtree(d)

    def verdict(d):
        edit(d / "IOP2_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "THIRD_ORDER_META_RESEARCH_SUPPORTED"))
    case("verdict_upgrade", verdict)

    def hyp(d):
        edit(d / "IOP2_RUN_REPORT.json", lambda o: o["hypotheses"]["H7_rsi3_meta_operator_improvement"].__setitem__("verdict", "SUPPORTED"))
    case("rsi3_upgrade", hyp)

    def pred(d):
        rep = json.loads((d / "IOP2_RUN_REPORT.json").read_text())
        row = rep["by_salt"]["salt1"]["greedy"]["sealed"]["rows"][0]
        i = 5; row["pred"] = row["pred"][:i] + ("1" if row["pred"][i] == "0" else "0") + row["pred"][i + 1:]
        (d / "IOP2_RUN_REPORT.json").write_text(json.dumps(rep, indent=1))
    case("prediction_bit", pred)

    def reg(d):
        edit(d / "registry_salt1_greedy.json", lambda o: o["entries"][0]["mechanism"]["specs"].append("COMPOSE"))
    case("registry_policy_edit", reg)

    def sig(d):
        edit(d / "registry_salt2_cost.json", lambda o: o.__setitem__("signature", "00" * 64))
    case("registry_signature", sig)

    def drop(d):
        (d / "collective_salt1.json").unlink()
    case("file_removed", drop)

    def salt(d):
        edit(d / "SALTS.revealed.json", lambda o: o["salts"].__setitem__("salt2", "00" * 16))
    case("salt_changed", salt)

    case("resigned_verdict", verdict, True)
    case("resigned_rsi3", hyp, True)
    case("resigned_prediction", pred, True)
    case("resigned_registry", reg, True)

    out = {"schema": "cain42.iop2.tamper.v1", "count": len(cases),
           "rejected": sum(c["rejected"] for c in cases), "cases": cases}
    (ROOT / "artifacts/iop2/IOP2_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "missed": [c["case"] for c in cases if not c["rejected"]]}, indent=1))


if __name__ == "__main__":
    main()
