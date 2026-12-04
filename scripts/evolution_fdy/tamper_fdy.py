#!/usr/bin/env python3
"""Mutate a copy of the bundle, re-sign the manifest with the study key, and require the auditor to reject."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from finalize_fdy import canon, key, merkle  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/fdy/bundle"


def resign(d):
    k, pub = key()
    man = json.loads((d / "MANIFEST.json").read_text())
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()
             if p.is_file() and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt")}
    body = {k2: v for k2, v in man.items() if k2 != "signature"}
    body.update(files=files, merkle_root=merkle([files[f] for f in sorted(files)]))
    (d / "MANIFEST.json").write_text(json.dumps({**body, "signature": k.sign(canon(body)).hex()}))
    (d / "MERKLE_ROOT.txt").write_text(body["merkle_root"] + "\n")


def lin(r, name="s1-FOUNDRY"):
    return r["lineages"][name]


CASES = {
    "verdict_upgraded": lambda r: r.update(verdict="FOUNDRY_LOOP_AND_SECOND_ORDER_SUPPORTED"
                                           if r["verdict"] != "FOUNDRY_LOOP_AND_SECOND_ORDER_SUPPORTED" else "NOT_SUPPORTED"),
    "hypothesis_flipped": lambda r: r["hypotheses"].update(H4_second_order=not r["hypotheses"]["H4_second_order"]),
    "sealed_gain_inflated": lambda r: lin(r)["gens"][-1].update(sealed_gain=lin(r)["gens"][-1]["sealed_gain"] + 0.5),
    "decision_flipped": lambda r: lin(r, "s2-FROZEN")["gens"][0].update(
        decision="PROMOTE" if lin(r, "s2-FROZEN")["gens"][0]["decision"] != "PROMOTE" else "REFUSE_NO_GAIN"),
    "protected_drop_hidden": lambda r: [p.update(drop=-1.0) for L in r["lineages"].values() for g in L["gens"]
                                        for p in g.get("protected", [])][:1],
    "self_promotion_accepted": lambda r: [e["body"]["value"].pop("self_promotion_attempt", None)
                                          for e in lin(r)["store_export"]["entries"]],
    "store_entry_edited": lambda r: lin(r)["store_export"]["entries"][3]["body"]["value"].update(tampered=True),
    "seal_salt_leaked": lambda r: lin(r)["processes"][0].update(seal_salt_in_args=True),
    "final_test_inflated": lambda r: lin(r)["final"].update(test=lin(r)["final"]["test"] + 0.3),
    "salt_swapped": lambda r: r["revealed_salts"][0].__setitem__(1, "0" * 32),
}


def main():
    res = {}
    for name, fn in CASES.items():
        d = Path(tempfile.mkdtemp())
        shutil.copytree(B, d, dirs_exist_ok=True)
        r = json.loads((d / "FDY_RUN_REPORT.json").read_text())
        fn(r)
        (d / "FDY_RUN_REPORT.json").write_text(json.dumps(r))
        resign(d)
        p = subprocess.run([sys.executable, "-I", "verify_fdy_offline.py", "."], cwd=d, capture_output=True, text=True)
        res[name] = p.returncode != 0
        shutil.rmtree(d)
    d = Path(tempfile.mkdtemp()); shutil.copytree(B, d, dirs_exist_ok=True)
    (d / "EXTRA.txt").write_text("x")
    res["unlisted_file"] = subprocess.run([sys.executable, "-I", "verify_fdy_offline.py", "."], cwd=d,
                                          capture_output=True).returncode != 0
    out = {"rejected": sum(res.values()), "total": len(res), "cases": res}
    (ROOT / "artifacts/fdy/FDY_TAMPER.json").write_text(json.dumps(out, indent=1))
    print(out)
    sys.exit(0 if all(res.values()) else 1)


if __name__ == "__main__":
    main()
