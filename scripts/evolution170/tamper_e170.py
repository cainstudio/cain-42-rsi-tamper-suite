"""E170 tamper fixtures: each mutates one thing in a copy of the bundle and the offline verifier must reject it."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e170/bundle"


def _edit_jsonl(p, fn):
    rows = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    fn(rows)
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))


def _resign(d):
    """Re-hash the manifest after a content edit (an attacker without the key): signature must then fail."""
    import hashlib
    man = json.loads((d / "E170_MANIFEST.json").read_text())
    for f in man["files"]:
        man["files"][f] = hashlib.sha256((d / f).read_bytes()).hexdigest()
    L = sorted(man["files"].values())
    while len(L) > 1:
        if len(L) % 2:
            L.append(L[-1])
        L = [hashlib.sha256((L[i] + L[i + 1]).encode()).hexdigest() for i in range(0, len(L), 2)]
    man["merkle_root"] = L[0]
    (d / "E170_MANIFEST.json").write_text(json.dumps(man, indent=1))


def fixtures():
    c0 = "raw/meta_test"
    return {
        "quality_inflated": lambda d: _edit_jsonl(d / c0 / "rows.jsonl", lambda r: r[0].update(quality=min(1.0, r[0]["quality"] + 0.3))),
        "choice_swapped": lambda d: _edit_jsonl(d / c0 / "rows.jsonl", lambda r: r[[i for i, x in enumerate(r) if x["arm"] == "P0"][0]].update(choice="K10")),
        "budget_exceeded": lambda d: _edit_jsonl(d / c0 / "rows.jsonl", lambda r: r[0].update(used=r[0]["budget"] + 5)),
        "theta_star_swapped": lambda d: (lambda p: p.write_text(json.dumps(dict(json.loads(p.read_text()), theta_star_meta_dev_gain=9.9))))(d / "raw/meta_search.json"),
        "row_deleted": lambda d: _edit_jsonl(d / c0 / "rows.jsonl", lambda r: r.pop(0)),
        "answer_key_edited": lambda d: (lambda k: ((d / "keys/answer_key.json").write_text(json.dumps(
            {u: (dict(v, h=[1.0] * len(v["h"])) if i == 0 else v) for i, (u, v) in enumerate(k.items())}))))(json.loads((d / "keys/answer_key.json").read_text())),
        "stat_inflated": lambda d: (lambda p: p.write_text(json.dumps(dict(json.loads(p.read_text()), hypotheses=dict(json.loads(p.read_text())["hypotheses"], H1=dict(json.loads(p.read_text())["hypotheses"]["H1"], mean_diff=0.5))))))(d / "E170_STATISTICAL_ANALYSIS.json"),
        "prereg_edited": lambda d: (lambda p: p.write_text(p.read_text().replace('"practical_threshold": 0.01', '"practical_threshold": 0.001')))(d / "E170_PREREGISTRATION.json"),
        "resigned_without_key": lambda d: (_edit_jsonl(d / c0 / "rows.jsonl", lambda r: r[0].update(quality=1.0)), _resign(d)),
        "source_smuggled": lambda d: ((d / "raw/extra.py").write_text("def episode(lab, theta, who):\n    pass\n"), _resign(d)),
    }


def main():
    res = {}
    for name, fn in fixtures().items():
        d = Path(tempfile.mkdtemp(prefix="e170-tamper-")) / "b"
        shutil.copytree(B, d)
        before = {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}
        try:
            fn(d)
            after = {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}
            if after == before:
                raise RuntimeError("fixture made no change")
        except Exception as e:  # noqa: BLE001
            res[name] = {"rejected": False, "error": f"fixture failed: {e}"}
            continue
        v = subprocess.run([sys.executable, "-I", str(d / "verify_e170_offline.py"), str(d)], capture_output=True, text=True)
        fails = [l for l in v.stdout.splitlines() if l.startswith("FAIL")]
        res[name] = {"rejected": v.returncode != 0, "failed_checks": [l.split()[1] for l in fails][:6]}
        shutil.rmtree(d.parent, ignore_errors=True)
    clean = subprocess.run([sys.executable, "-I", str(B / "verify_e170_offline.py"), str(B)], capture_output=True, text=True)
    out = {"fixtures": res, "all_rejected": all(v["rejected"] for v in res.values()), "untampered_passes": clean.returncode == 0,
           "n": len(res)}
    (ROOT / "artifacts/e170/E170_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v["rejected"] for k, v in res.items()}), "all_rejected", out["all_rejected"], "clean", out["untampered_passes"])
    return 0 if out["all_rejected"] and out["untampered_passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
