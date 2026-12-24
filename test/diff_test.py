#!/usr/bin/env python3
"""Differential test: vani-json's json_validate against Python's strict json.

Generates random documents (valid ones with random whitespace and escapes,
plus byte mutations of them) and compares "valid?" verdicts. Python's json
is made strict to match RFC 8259 + I-JSON: no NaN/Infinity, no lone
surrogates (escaped or raw), strict UTF-8, depth <= 64.
  python3 test/diff_test.py [count] [seed]
"""
import json, random, subprocess, sys, os

HERE = os.path.dirname(os.path.abspath(__file__))

def py_valid(b):
    try:
        s = b.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    def bad_const(x):
        raise ValueError(x)
    try:
        v = json.loads(s, parse_constant=bad_const, object_pairs_hook=lambda kv: ("__pairs__", kv))   # keep duplicate keys
    except (ValueError, RecursionError):
        return False
    def walk(x, d):
        if d > 64:
            return False
        if isinstance(x, str):
            return not any(0xD800 <= ord(c) <= 0xDFFF for c in x)
        if isinstance(x, list):
            return all(walk(y, d + 1) for y in x)
        if isinstance(x, tuple):
            return all(walk(k, d + 1) and walk(y, d + 1) for k, y in x[1])
        return True
    # depth: containers count from 1
    def depth(x):
        if isinstance(x, list):
            return 1 + max([depth(y) for y in x] or [0])
        if isinstance(x, tuple):
            return 1 + max([depth(y) for _, y in x[1]] or [0])
        return 0
    if depth(v) > 64:
        return False
    return walk(v, 0)

def rand_str(r):
    out = []
    for _ in range(r.randint(0, 8)):
        k = r.random()
        if k < 0.6: out.append(r.choice("abcxyz019 _-/"))
        elif k < 0.7: out.append(r.choice(['\\"', "\\\\", "\\/", "\\n", "\\t", "\\b", "\\f", "\\r"]))
        elif k < 0.8: out.append("\\u%04x" % r.choice([0x41, 0xe9, 0x20ac, 0x7f, 0x1f]))
        elif k < 0.85: out.append(r.choice(["\\ud83d\\ude00", "\\ud800", "\\udc00", "\\ud800\\u0041"]))
        else: out.append(r.choice(["é", "€", "😀", "ü"]))
    return '"' + "".join(out) + '"'

def rand_num(r):
    s = r.choice(["", "-"]) + r.choice(["0", str(r.randint(1, 10**r.randint(1, 20)))])
    if r.random() < 0.3: s += "." + str(r.randint(0, 999))
    if r.random() < 0.2: s += r.choice("eE") + r.choice(["", "+", "-"]) + str(r.randint(0, 99))
    return s

def ws(r):
    return "".join(r.choice(" \t\n\r") for _ in range(r.choice([0, 0, 0, 1, 2])))

def rand_val(r, d):
    k = r.random()
    if d < 12 and k < 0.2:
        return "[" + ws(r) + ("," + ws(r)).join(rand_val(r, d + 1) for _ in range(r.randint(0, 4))) + ws(r) + "]"
    if d < 12 and k < 0.4:
        items = [rand_str(r) + ws(r) + ":" + ws(r) + rand_val(r, d + 1) for _ in range(r.randint(0, 4))]
        return "{" + ws(r) + ("," + ws(r)).join(items) + ws(r) + "}"
    if k < 0.6: return rand_str(r)
    if k < 0.8: return rand_num(r)
    return r.choice(["true", "false", "null"])

def mutate(r, b):
    b = bytearray(b)
    for _ in range(r.randint(1, 3)):
        if not b: break
        p = r.randrange(len(b))
        k = r.random()
        if k < 0.3: b[p] = r.randrange(256)
        elif k < 0.5: del b[p]
        elif k < 0.6: del b[p:]
        elif k < 0.8: b.insert(p, r.choice(b'{}[]",:\\ 0-eE.tfnu'))
        else: b[p:p] = r.choice([b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\x80", b"\x00", b"NaN", b"1e", b"01"])
    return bytes(b)

def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    r = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    docs = []
    while len(docs) < count:
        b = (ws(r) + rand_val(r, 0) + ws(r)).encode("utf-8")
        docs.append(b if r.random() < 0.4 else mutate(r, b))
    docs = [d for d in docs if len(d) <= 16000]
    inp = "\n".join(d.hex() if d else "-" for d in docs) + "\n.\n"
    p = subprocess.run(["vanic", "run", os.path.join(HERE, "diff_main.vani")], input=inp, capture_output=True, text=True, timeout=3600)
    got = [int(x) for x in p.stdout.split()]
    if len(got) != len(docs):
        print("driver output mismatch:", len(got), "verdicts for", len(docs), "documents\n", p.stderr[-2000:])
        return 1
    bad = 0
    nvalid = 0
    for d, g in zip(docs, got):
        want = py_valid(d)
        nvalid += want
        if want != (g == 0):
            bad += 1
            if bad <= 15:
                print(f"DISAGREE python={'valid' if want else 'invalid'} vani={g}: {d!r}")
    print(f"diff_test: {len(docs)} documents ({nvalid} valid per Python), {bad} disagreements")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
