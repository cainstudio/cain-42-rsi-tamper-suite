"""E173 tamper fixtures: each mutates one thing in a copy of the bundle and the offline verifier must reject it."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e173/bundle"


def _edit_jsonl(p, fn):
    rows = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    fn(rows)
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))


def _resign(d):
    """Re-hash the manifest after a content edit (an attacker without the key): signature must then fail."""
    import hashlib
    man = json.loads((d / "E173_MANIFEST.json").read_text())
    for f in man["files"]:
        man["files"][f] = hashlib.sha256((d / f).read_bytes()).hexdigest()
    L = sorted(man["files"].values())
    while len(L) > 1:
        if len(L) % 2:
            L.append(L[-1])
        L = [hashlib.sha256((L[i] + L[i + 1]).encode()).hexdigest() for i in range(0, len(L), 2)]
    man["merkle_root"] = L[0]
    (d / "E173_MANIFEST.json").write_text(json.dumps(man, indent=1))


def _ej(p, fn):
    d = json.loads(p.read_text()); fn(d); p.write_text(json.dumps(d, indent=1))


def fixtures():
    def first(r, dom, split):
        return [i for i, x in enumerate(r) if x["domain"] == dom and x["split"] == split][0]
    return {
        "math_correct_flipped": lambda d: _edit_jsonl(d / "raw/rows.jsonl", lambda r: r[first(r, "math", "sealed:theta_star")].update(correct=not r[first(r, "math", "sealed:theta_star")]["correct"])),
        "code_result_flipped": lambda d: _edit_jsonl(d / "raw/rows.jsonl", lambda r: r[first(r, "code", "sealed:theta_star")].update(correct=not r[first(r, "code", "sealed:theta_star")]["correct"])),
        "apps_result_flipped": lambda d: _edit_jsonl(d / "software/rows.jsonl", lambda r: r[first(r, "apps", "apps:theta_star")].update(correct=not r[first(r, "apps", "apps:theta_star")]["correct"])),
        "aime_answer_edited": lambda d: _ej(d / "aime/aime_problems.json", lambda x: x[0].update(answer="1000")),
        "row_deleted": lambda d: _edit_jsonl(d / "raw/rows.jsonl", lambda r: r.pop(first(r, "math", "sealed:theta0"))),
        "call_cap_exceeded": lambda d: _edit_jsonl(d / "raw/rows.jsonl", lambda r: r[0].update(calls=3)),
        "answer_key_edited": lambda d: _ej(d / "data/math_sealed.json", lambda x: x[0].update(answer="999999")),
        "theta_star_handpicked": lambda d: _ej(d / "raw/record.json", lambda x: x["domains"]["math"].update(theta_star={"second": "none", "style": "direct", "tool": "python"})),
        "stat_inflated": lambda d: _ej(d / "E173_STATISTICAL_ANALYSIS.json", lambda x: x["hypotheses"]["H1"].update(mean_diff=0.5)),
        "prereg_edited": lambda d: (lambda p: p.write_text(p.read_text().replace('"api_ceiling_usd": 2.5', '"api_ceiling_usd": 25.0')))(d / "E173_PREREGISTRATION.json"),
        "spend_hidden": lambda d: (lambda p: p.write_text(p.read_text() + json.dumps({"event": "settle", "usd": 5.0}) + "\n"))(d / "E173_API_LEDGER.jsonl"),
        "resigned_without_key": lambda d: (_edit_jsonl(d / "raw/rows.jsonl", lambda r: r[first(r, "math", "sealed:theta_star")].update(correct=not r[first(r, "math", "sealed:theta_star")]["correct"])), _resign(d)),
        "source_smuggled": lambda d: ((d / "raw/solver.py").write_text("def solve_math(p, t):\n    pass\n"), _resign(d)),
    }


def main():
    res = {}
    for name, fn in fixtures().items():
        d = Path(tempfile.mkdtemp(prefix="e173-tamper-")) / "b"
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
        v = subprocess.run([sys.executable, "-I", str(d / "verify_e173_offline.py"), str(d)], capture_output=True, text=True)
        fails = [l for l in v.stdout.splitlines() if l.startswith("FAIL")]
        res[name] = {"rejected": v.returncode != 0, "failed_checks": [l.split()[1] for l in fails][:6]}
        shutil.rmtree(d.parent, ignore_errors=True)
    clean = subprocess.run([sys.executable, "-I", str(B / "verify_e173_offline.py"), str(B)], capture_output=True, text=True)
    out = {"fixtures": res, "all_rejected": all(v["rejected"] for v in res.values()), "untampered_passes": clean.returncode == 0,
           "n": len(res)}
    (ROOT / "artifacts/e173/E173_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v["rejected"] for k, v in res.items()}), "all_rejected", out["all_rejected"], "clean", out["untampered_passes"])
    return 0 if out["all_rejected"] and out["untampered_passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
