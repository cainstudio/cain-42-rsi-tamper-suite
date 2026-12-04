import base64, hashlib, json, os, shutil, subprocess, sys, tempfile
SRC, K = sys.argv[1], sys.argv[2]
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def run(d, *a):
    p = subprocess.run([sys.executable, "-I", "verify_keystone.py", *a], cwd=d, capture_output=True, text=True)
    return p.returncode, (p.stdout.strip().splitlines() or [""])[-1]
def case(name, mutate, pin=None):
    d = tempfile.mkdtemp(); shutil.copytree(SRC, d, dirs_exist_ok=True)
    extra = mutate(d)
    rc, last = run(d, "--pinned-pub", pin or extra or K)
    print(f"| {name} | exit {rc} | {last} |"); shutil.rmtree(d)
def jl(d, f): return json.load(open(os.path.join(d, f)))
def jw(d, f, o): json.dump(o, open(os.path.join(d, f), "w"), sort_keys=True)
def flip_verdict(d):
    r = jl(d, "record-0005.json"); r["verdict"] = "VERIFIED_FIX"; jw(d, "record-0005.json", r)
def flip_code(d):
    r = jl(d, "record-0001.json"); r["fixed_code"] += "\n# x"; jw(d, "record-0001.json", r)
def rehash_no_key(d):
    r = jl(d, "record-0005.json"); r["verdict"] = "VERIFIED_FIX"
    body = {k: v for k, v in r.items() if k not in ("record_hash", "signature_b64", "public_key_b64")}
    r["record_hash"] = hashlib.sha256(canon(body)).hexdigest(); jw(d, "record-0005.json", r)
def remove(d): os.remove(os.path.join(d, "record-0007.json"))
def reorder(d):
    a, b = os.path.join(d, "record-0002.json"), os.path.join(d, "record-0003.json"); t = a + ".t"
    os.rename(a, t); os.rename(b, a); os.rename(t, b)
def resign(d):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    k = Ed25519PrivateKey.generate()
    pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    prev = None; hashes = []
    files = sorted(f for f in os.listdir(d) if f.startswith("record-"))
    for f in files:
        r = jl(d, f)
        if f == "record-0005.json": r["verdict"] = "VERIFIED_FIX"
        if prev: r["prev_record_hash"] = prev
        body = {x: v for x, v in r.items() if x not in ("record_hash", "signature_b64", "public_key_b64")}
        r["record_hash"] = hashlib.sha256(canon(body)).hexdigest()
        r["signature_b64"] = base64.b64encode(k.sign(r["record_hash"].encode())).decode(); r["public_key_b64"] = pub
        jw(d, f, r); prev = r["record_hash"]; hashes.append(prev)
    h = jl(d, "head.json"); h["record_hashes"] = hashes
    h["key_fingerprint"] = "SHA256:" + hashlib.sha256(base64.b64decode(pub)).hexdigest()
    body = {x: v for x, v in h.items() if x not in ("head_hash", "signature_b64")}
    h["head_hash"] = hashlib.sha256(canon(body)).hexdigest()
    h["signature_b64"] = base64.b64encode(k.sign(h["head_hash"].encode())).decode(); jw(d, "head.json", h)
    jw(d, "public_key.json", {**jl(d, "public_key.json"), "public_key_b64": pub})
    return pub
print("| Tamper | Exit | Verifier's last line |\n|---|---|---|")
case("None (control)", lambda d: None)
case("Change a NOT_VERIFIED verdict to VERIFIED_FIX", flip_verdict)
case("Append one line to a fixed file", flip_code)
case("Change verdict and recompute record_hash (no key)", rehash_no_key)
case("Delete the last record", remove)
case("Swap two records' positions", reorder)
case("Forge: new key, re-sign everything, replace public_key.json; auditor pins the REAL key", lambda d: (resign(d), None)[1])
case("Same forgery, but auditor trusts the key shipped in the zip", resign)
