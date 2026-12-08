#!/usr/bin/env python3
"""Counts android.graphics.Bitmap instances in an Android hprof (am dumpheap): hprof_bitmaps.py FILE -> JSON on stdout
with the number of bitmaps per width x height and their pixel bytes (width * height * 4)."""
import json, struct, sys
from collections import Counter

f = open(sys.argv[1], "rb").read()
p = f.index(b"\0") + 1
idsz = struct.unpack(">I", f[p:p + 4])[0]
p += 12
rid = (lambda b, o: struct.unpack(">I", b[o:o + 4])[0]) if idsz == 4 else (lambda b, o: struct.unpack(">Q", b[o:o + 8])[0])
TSIZE = {2: idsz, 4: 1, 5: 2, 6: 4, 7: 8, 8: 1, 9: 2, 10: 4, 11: 8}
strings, cls_name, classes, insts = {}, {}, {}, []
while p < len(f):
    tag, _, ln = struct.unpack(">BII", f[p:p + 9]); p += 9
    body, end = p, p + ln
    if tag == 0x01:
        strings[rid(f, body)] = f[body + idsz:end].decode("utf-8", "replace")
    elif tag == 0x02:
        cls_name[rid(f, body + 4)] = rid(f, body + 8 + idsz)
    elif tag in (0x0C, 0x1C):
        q = body
        while q < end:
            st = f[q]; q += 1
            if st == 0xFF: q += idsz
            elif st in (0x01,): q += 2 * idsz
            elif st in (0x02, 0x03): q += idsz + 8
            elif st == 0x04: q += idsz + 4
            elif st == 0x05: q += idsz
            elif st == 0x06: q += idsz + 4
            elif st == 0x07: q += idsz
            elif st == 0x08: q += idsz + 8
            elif st in (0x89, 0x8A, 0x8B, 0x8D, 0x8E, 0x90): q += idsz + (8 if st == 0x8E else 0)
            elif st == 0x8C: q += idsz
            elif st == 0xFE: q += 4 + idsz
            elif st == 0x20:
                cid = rid(f, q); sup = rid(f, q + 4 + idsz); q += 7 * idsz + 8
                n = struct.unpack(">H", f[q:q + 2])[0]; q += 2
                for _ in range(n):
                    t = f[q + 2]; q += 3 + TSIZE[t]
                n = struct.unpack(">H", f[q:q + 2])[0]; q += 2
                for _ in range(n):
                    t = f[q + idsz]; q += idsz + 1 + TSIZE[t]
                n = struct.unpack(">H", f[q:q + 2])[0]; q += 2
                fields = []
                for _ in range(n):
                    fields.append((rid(f, q), f[q + idsz])); q += idsz + 1
                classes[cid] = (sup, fields)
            elif st == 0x21:
                cid = rid(f, q + idsz + 4); n = struct.unpack(">I", f[q + 2 * idsz + 4:q + 2 * idsz + 8])[0]
                insts.append((cid, q + 2 * idsz + 8, n)); q += 2 * idsz + 8 + n
            elif st == 0x22:
                n = struct.unpack(">I", f[q + idsz + 4:q + idsz + 8])[0]; q += 2 * idsz + 8 + n * idsz
            elif st in (0x23, 0xC3):
                n, t = struct.unpack(">IB", f[q + idsz + 4:q + idsz + 9]); q += idsz + 9 + (n * TSIZE[t] if st == 0x23 else 0)
            else:
                raise SystemExit(f"unknown sub-record {st:#x} at {q}")
    p = end

name = lambda cid: strings.get(cls_name.get(cid), "?")
bm = [c for c in classes if name(c) == "android.graphics.Bitmap"]
out = {"bitmaps": 0, "pixel_bytes": 0, "sizes": {}}
if bm:
    layout, c = [], bm[0]
    while c in classes:
        layout += classes[c][1]; c = classes[c][0]
    sizes = Counter()
    for cid, o, n in insts:
        if cid != bm[0]:
            continue
        vals, q = {}, o
        for fid, t in layout:
            sz = TSIZE[t]
            if t == 10:
                vals[strings.get(fid)] = struct.unpack(">i", f[q:q + 4])[0]
            q += sz
        sizes[(vals.get("mWidth"), vals.get("mHeight"))] += 1
    out["bitmaps"] = sum(sizes.values())
    out["pixel_bytes"] = sum(w * h * 4 * k for (w, h), k in sizes.items() if w and h)
    out["sizes"] = {f"{w}x{h}": k for (w, h), k in sizes.most_common()}
print(json.dumps(out))
