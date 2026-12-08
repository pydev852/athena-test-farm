#!/usr/bin/env python3
"""hprofhist: class histogram of an Android (ART) hprof for leakhunt.py, without any external tool.

usage: hprofhist.py hist FILE.hprof OUT.json      instances and shallow bytes per class, per heap (app/zygote/image),
                                                  GC root counts by type (JNI global refs included)
       hprofhist.py diff A.json B.json [N]        the N classes of the app heap that grew most from A to B
       hprofhist.py series OUT.md A.json B.json ...  a table of the classes that grew in every step

Records parsed: STRING, LOAD_CLASS, HEAP_DUMP(_SEGMENT) with the standard sub-records and ART's extensions (0x89-0x90,
0xC3 PRIMITIVE_ARRAY_NODATA, 0xFE HEAP_DUMP_INFO).
"""
import json, mmap, struct, sys
from collections import defaultdict

PRIM = {4: ("boolean", 1), 5: ("char", 2), 6: ("float", 4), 7: ("double", 8), 8: ("byte", 1), 9: ("short", 2),
        10: ("int", 4), 11: ("long", 8)}
ROOTS = {0xFF: "unknown", 0x01: "jni_global", 0x02: "jni_local", 0x03: "java_frame", 0x04: "native_stack",
         0x05: "sticky_class", 0x06: "thread_block", 0x07: "monitor_used", 0x08: "thread_object",
         0x89: "interned_string", 0x8A: "finalizing", 0x8B: "debugger", 0x8C: "reference_cleanup",
         0x8D: "vm_internal", 0x8E: "jni_monitor", 0x90: "unreachable"}


def hist(path):
    f = open(path, "rb")
    m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    z = m.find(b"\0")
    p = z + 1
    ids = struct.unpack_from(">I", m, p)[0]
    p += 12
    idf = ">I" if ids == 4 else ">Q"
    tsz = dict((k, v[1]) for k, v in PRIM.items()); tsz[2] = ids
    strings, cname, csize = {}, {}, {}
    cls_of = {}  # class id -> name string id
    heap = "default"
    count = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    roots = defaultdict(int)
    n = len(m)
    u4 = struct.Struct(">I").unpack_from
    u2 = struct.Struct(">H").unpack_from
    uid = struct.Struct(idf).unpack_from
    while p < n:
        tag = m[p]; ln = u4(m, p + 5)[0]; body = p + 9; p = body + ln
        if tag == 0x01:
            sid = uid(m, body)[0]
            strings[sid] = bytes(m[body + ids:body + ln]).decode("utf-8", "replace")
        elif tag == 0x02:
            cid = uid(m, body + 4)[0]; nid = uid(m, body + 8 + ids)[0]
            cls_of[cid] = nid
        elif tag in (0x0C, 0x1C):
            q, end = body, body + ln
            while q < end:
                st = m[q]; q += 1
                if st == 0x21:  # instance
                    cid = uid(m, q + ids + 4)[0]; flen = u4(m, q + 2 * ids + 4)[0]
                    c = count[heap][cid]; c[0] += 1; c[1] += csize.get(cid, flen + 8)
                    q += 2 * ids + 8 + flen
                elif st == 0x22:  # object array
                    cnt = u4(m, q + ids + 4)[0]; cid = uid(m, q + ids + 8)[0]
                    c = count[heap][("objarr", cid)]; c[0] += 1; c[1] += 16 + cnt * 4
                    q += 2 * ids + 8 + cnt * ids
                elif st == 0x23:  # primitive array
                    cnt = u4(m, q + ids + 4)[0]; t = m[q + ids + 8]
                    c = count[heap][("prim", t)]; c[0] += 1; c[1] += 16 + cnt * PRIM[t][1]
                    q += ids + 9 + cnt * PRIM[t][1]
                elif st == 0xC3:
                    cnt = u4(m, q + ids + 4)[0]; t = m[q + ids + 8]
                    c = count[heap][("prim", t)]; c[0] += 1; c[1] += 16 + cnt * PRIM[t][1]
                    q += ids + 9
                elif st == 0x20:  # class dump
                    cid = uid(m, q)[0]
                    q += 7 * ids + 4
                    csize[cid] = u4(m, q)[0]; q += 4
                    k = u2(m, q)[0]; q += 2
                    for _ in range(k):
                        t = m[q + 2]; q += 3 + tsz[t]
                    k = u2(m, q)[0]; q += 2
                    for _ in range(k):
                        t = m[q + ids]; q += ids + 1 + tsz[t]
                    k = u2(m, q)[0]; q += 2 + k * (ids + 1)
                    c = count[heap][("class", 0)]; c[0] += 1
                elif st == 0xFE:
                    ht = u4(m, q)[0]; hn = uid(m, q + 4)[0]
                    heap = strings.get(hn, str(ht)); q += 4 + ids
                elif st in (0x01,):
                    roots["jni_global"] += 1; q += 2 * ids
                elif st in (0x02, 0x03, 0x08, 0x8E):
                    roots[ROOTS[st]] += 1; q += ids + 8
                elif st in (0x04, 0x06):
                    roots[ROOTS[st]] += 1; q += ids + 4
                elif st in (0xFF, 0x05, 0x07, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x90):
                    roots[ROOTS[st]] += 1; q += ids
                else:
                    raise ValueError(f"unknown sub-record 0x{st:02x} at {q - 1}")
    def name(k):
        if isinstance(k, tuple):
            if k[0] == "prim":
                return PRIM[k[1]][0] + "[]"
            if k[0] == "class":
                return "java.lang.Class (dumps)"
            return strings.get(cls_of.get(k[1]), f"class@{k[1]:x}").replace("/", ".")
        return strings.get(cls_of.get(k), f"class@{k:x}").replace("/", ".")
    out = {"file": path, "heaps": {}, "classes": {}, "roots": dict(roots)}
    for h, d in count.items():
        agg = defaultdict(lambda: [0, 0])
        for k, (c, b) in d.items():
            a = agg[name(k)]; a[0] += c; a[1] += b
        out["heaps"][h] = {"objects": sum(v[0] for v in agg.values()), "bytes": sum(v[1] for v in agg.values())}
        out["classes"][h] = dict(agg)
    return out


def app(j):
    return j["classes"].get("app", {})


def diff(a, b, top=40):
    A, B = app(a), app(b)
    rows = []
    for k in set(A) | set(B):
        ca, ba = A.get(k, [0, 0]); cb, bb = B.get(k, [0, 0])
        if cb != ca or bb != ba:
            rows.append((bb - ba, cb - ca, k, cb, bb))
    rows.sort(reverse=True)
    return rows[:top], sorted(rows, key=lambda r: -r[1])[:top]


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "hist":
        j = hist(sys.argv[2])
        json.dump(j, open(sys.argv[3], "w"))
        a = j["heaps"].get("app", {})
        print(f"{sys.argv[2]}: app heap {a.get('objects')} objects {a.get('bytes')} bytes; roots {j['roots']}")
    elif cmd == "diff":
        a, b = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
        top = int(sys.argv[4]) if len(sys.argv) > 4 else 40
        by_b, by_c = diff(a, b, top)
        print(f"app heap: {a['heaps'].get('app')} -> {b['heaps'].get('app')}")
        print(f"roots: {a['roots']} -> {b['roots']}")
        print("by bytes:")
        for db, dc, k, cb, bb in by_b:
            print(f"  {db:+11d} B {dc:+8d} obj  {k}  (now {cb} obj, {bb} B)")
        print("by count:")
        for db, dc, k, cb, bb in by_c:
            print(f"  {dc:+8d} obj {db:+11d} B  {k}  (now {cb} obj, {bb} B)")
    elif cmd == "series":
        js = [json.load(open(x)) for x in sys.argv[3:]]
        names = set()
        for j in js:
            names |= set(app(j))
        grow = []
        for k in names:
            cs = [app(j).get(k, [0, 0])[0] for j in js]
            if all(cs[i + 1] >= cs[i] for i in range(len(cs) - 1)) and cs[-1] - cs[0] >= 20:
                grow.append((cs[-1] - cs[0], k, cs, [app(j).get(k, [0, 0])[1] for j in js]))
        grow.sort(reverse=True)
        with open(sys.argv[2], "w") as o:
            o.write("| class | " + " | ".join(f"#{i}" for i in range(len(js))) + " | bytes first -> last |\n")
            o.write("|---|" + "---|" * len(js) + "---|\n")
            for d, k, cs, bs in grow[:80]:
                o.write(f"| {k} | " + " | ".join(str(c) for c in cs) + f" | {bs[0]} -> {bs[-1]} |\n")
        print(f"{len(grow)} classes grew monotonically by >= 20 instances")
