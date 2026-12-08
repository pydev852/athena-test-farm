#!/usr/bin/env python3
"""nheap: native heap dumps (am dumpheap -n, malloc debug "backtrace") for leakhunt.py: parse, symbolize, diff.

usage: nheap.py parse DUMP.txt OUT.json                 live allocations grouped by backtrace (frames as lib+offset)
       nheap.py report OUT.md LIBDIR SYMBOLIZER A.json B.json [C.json ...]
            the allocation sites (backtraces) whose live bytes grew from the first dump to the last, with the bytes at
            every dump, symbolized with SYMBOLIZER (llvm-symbolizer) against the libraries in LIBDIR (basename match;
            the unstripped libathena.so there); also a roll-up by the first frame in libathena.so
       nheap.py unreach IN.txt OUT.txt LIBDIR SYMBOLIZER  symbolize the libathena frames of dumpsys meminfo --unreachable
"""
import json, os, re, subprocess, sys
from collections import defaultdict


def parse(path):
    allocs = defaultdict(lambda: [0, 0])  # bt tuple -> [bytes, count]
    maps = []
    total = None
    inmaps = False
    for l in open(path, errors="replace"):
        if l.startswith("MAPS"):
            inmaps = True; continue
        if inmaps:
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+) \S+ \S+\s*(.*)", l)
            if m:
                maps.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(4), 16), m.group(5).strip()))
            continue
        if l.startswith("Total memory:"):
            total = int(l.split(":")[1])
        m = re.match(r"z (\d)\s+sz\s+(\d+)\s+num\s+(\d+)\s+bt\s*(.*)", l)
        if m:
            sz, num = int(m.group(2)), int(m.group(3))
            bt = tuple(int(x, 16) for x in m.group(4).split())
            a = allocs[bt]; a[0] += sz * num; a[1] += num
    maps.sort()
    base = {}
    for s, e, off, p in maps:
        if p and off == 0 and p not in base:
            base[p] = s
    starts = [m[0] for m in maps]
    import bisect

    def loc(pc):
        i = bisect.bisect_right(starts, pc) - 1
        if i >= 0 and maps[i][0] <= pc < maps[i][1]:
            p = maps[i][3]
            b = base.get(p, maps[i][0] - maps[i][2])
            return f"{os.path.basename(p) or '?'}+0x{pc - b:x}"
        return f"?+0x{pc:x}"
    out = defaultdict(lambda: [0, 0])
    for bt, (b, c) in allocs.items():
        k = " ".join(loc(pc) for pc in bt)
        o = out[k]; o[0] += b; o[1] += c
    paths = sorted({os.path.basename(p) for _, _, _, p in maps if p.endswith(".so")})
    fullpaths = sorted({p for _, _, _, p in maps if p.endswith(".so")})
    return {"file": path, "total": total, "sites": dict(out), "libs": paths, "lib_paths": fullpaths,
            "bytes": sum(v[0] for v in out.values()), "allocs": sum(v[1] for v in out.values())}


SKIP = ("libc_malloc_debug.so", "libc.so", "libc++.so")


def symbolize(frames, libdir, symbolizer):
    """{"lib+0xoff": "func file:line"} for the frames whose library is in libdir"""
    by = defaultdict(list)
    for f in frames:
        lib, off = f.rsplit("+", 1)
        if os.path.exists(os.path.join(libdir, lib)):
            by[lib].append(off)
    res = {}
    for lib, offs in by.items():
        offs = sorted(set(offs))
        try:
            r = subprocess.run([symbolizer, "--obj=" + os.path.join(libdir, lib), "--functions=linkage", "--inlining=false"],
                               input="\n".join(offs) + "\n", capture_output=True, text=True, timeout=300)
        except Exception as e:
            print("symbolizer failed:", e); continue
        blocks = [b.strip().splitlines() for b in r.stdout.strip().split("\n\n")]
        for off, b in zip(offs, blocks):
            fn = b[0] if b else "?"
            src = re.sub(r".*/app/src/main/cpp/", "", b[1]) if len(b) > 1 else ""
            res[f"{lib}+{off}"] = f"{fn} {src}".strip()
    return res


WRAP = ("ng_malloc", "ng_calloc", "ng_realloc", "ng_strdup", "ng_add_alloc")


def first_app(frames, sym=None):
    for f in frames:
        if f.startswith("libathena.so+") and not (sym or {}).get(f, "").startswith(WRAP):
            return f
    for f in frames:
        if not f.startswith(SKIP):
            return f
    return frames[0] if frames else "?"


def report(out, libdir, symbolizer, files):
    js = [json.load(open(f)) for f in files]
    keys = set()
    for j in js:
        keys |= set(j["sites"])
    rows = []
    for k in keys:
        bs = [j["sites"].get(k, [0, 0])[0] for j in js]
        cs = [j["sites"].get(k, [0, 0])[1] for j in js]
        rows.append((bs[-1] - bs[0], k, bs, cs))
    rows.sort(reverse=True)
    frames = set()
    for _, k, _, _ in rows[:60] + rows[-15:]:
        frames |= set(k.split())
    for k in keys:
        frames |= {f for f in k.split() if f.startswith("libathena.so+")}
    sym = symbolize(frames, libdir, symbolizer)
    roll = defaultdict(lambda: [[0] * len(js), [0] * len(js)])
    for k in keys:
        r = roll[first_app(k.split(), sym)]
        for i, j in enumerate(js):
            v = j["sites"].get(k, [0, 0]); r[0][i] += v[0]; r[1][i] += v[1]
    S = lambda f: f"{f} {sym.get(f, '')}".strip()
    with open(out, "w") as o:
        o.write("# Native heap: live allocations by backtrace (malloc debug)\n\n")
        o.write("| dump | live bytes | allocations |\n|---|---|---|\n")
        for f, j in zip(files, js):
            o.write(f"| {os.path.basename(f)} | {j['bytes']} | {j['allocs']} |\n")
        o.write("\n## By first libathena.so frame (or first non-allocator frame)\n\n")
        o.write("| site | " + " | ".join(f"#{i} B (n)" for i in range(len(js))) + " | growth B |\n")
        o.write("|---|" + "---|" * len(js) + "---|\n")
        rr = sorted(roll.items(), key=lambda kv: -(kv[1][0][-1] - kv[1][0][0]))
        for f, (bs, cs) in rr[:40]:
            o.write(f"| {S(f)} | " + " | ".join(f"{b} ({c})" for b, c in zip(bs, cs)) + f" | {bs[-1] - bs[0]:+d} |\n")
        o.write("\n## Backtraces that grew most (first to last dump)\n\n")
        for d, k, bs, cs in rows[:40]:
            if d <= 0:
                break
            o.write(f"### {d:+d} B: bytes {bs}, allocations {cs}\n```\n")
            for f in k.split()[:16]:
                o.write(f"  {S(f)}\n")
            o.write("```\n")
        o.write("\n## Backtraces that shrank most\n\n")
        for d, k, bs, cs in sorted(rows)[:10]:
            if d >= 0:
                break
            o.write(f"- {d:+d} B {bs}: " + " < ".join(S(f) for f in k.split()[:6]) + "\n")
    return sym


def unreach(inp, out, libdir, symbolizer):
    t = open(inp, errors="replace").read()
    frames = set()
    for m in re.finditer(r"pc ([0-9a-f]+)\s+(\S+libathena\.so)", t):
        frames.add(f"libathena.so+0x{int(m.group(1), 16):x}")
    sym = symbolize(frames, libdir, symbolizer)
    def rep(m):
        f = f"libathena.so+0x{int(m.group(1), 16):x}"
        return m.group(0) + "  [" + sym.get(f, "?") + "]"
    open(out, "w").write(re.sub(r"pc ([0-9a-f]+)\s+(\S+libathena\.so)[^\n]*", rep, t))


if __name__ == "__main__":
    c = sys.argv[1]
    if c == "parse":
        j = parse(sys.argv[2]); json.dump(j, open(sys.argv[3], "w"))
        print(f"{sys.argv[2]}: {j['bytes']} live bytes in {j['allocs']} allocations, {len(j['sites'])} backtraces (total {j['total']})")
    elif c == "report":
        report(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:])
    elif c == "unreach":
        unreach(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
