#!/usr/bin/env python3
"""cmp.py GO_OUT C_OUT: Go vs C helper output. TIME:<ms> is compared apart (max |delta| reported); the
"Process ID" line is not compared; Go's shutdown race line ("... use of closed file" or "... i/o timeout" at the very end) is counted
apart. Differences are shown as aligned hunks."""
import difflib, re, sys
TIME = re.compile(rb"TIME:(-?\d+)")
PID = re.compile(rb"^Process ID \(PID\): \d+$")
RACE = (b"ERR Received error on hook: netlink receive: use of closed file",
        b"ERR Received error on hook: netlink receive: i/o timeout")
def load(p):
    lines = open(p, "rb").read().split(b"\n")
    if lines and lines[-1] == b"": lines.pop()
    return lines
args = [a for a in sys.argv[1:] if not a.startswith("--")]
g, c = load(args[0]), load(args[1])
if "--marker" in sys.argv:
    mk = sys.argv[sys.argv.index("--marker") + 1].encode()
    args = [a for a in args if a != mk.decode()]
    end = sys.argv[sys.argv.index("--end-marker") + 1].encode() if "--end-marker" in sys.argv else None
    args = [a for a in args if not end or a != end.decode()]
    def cut(lines):
        for i, l in enumerate(lines):
            if mk in l:
                for j in range(i, len(lines)):
                    if end and end in lines[j]:
                        return lines[i:j + 1]
                return lines[i:]
        return []
    g, c = cut(g), cut(c)
race = 0
while g and g[-1] in RACE:
    g.pop(); race += 1
gp = [l for l in g if not PID.match(l)]; cp = [l for l in c if not PID.match(l)]
ng = [TIME.sub(b"TIME:*", l) for l in gp]; nc = [TIME.sub(b"TIME:*", l) for l in cp]
sm = difflib.SequenceMatcher(None, ng, nc, autojunk=False)
diff = 0; maxdt = 0; shown = 0
for op, a1, a2, b1, b2 in sm.get_opcodes():
    if op == "equal":
        for i, j in zip(range(a1, a2), range(b1, b2)):
            ta, tb = TIME.search(gp[i]), TIME.search(cp[j])
            if ta and tb: maxdt = max(maxdt, abs(int(ta.group(1)) - int(tb.group(1))))
        continue
    diff += max(a2 - a1, b2 - b1)
    if shown < 12:
        shown += 1
        print(f"--- {op} go[{a1}:{a2}] c[{b1}:{b2}]")
        for i in range(max(0, a1 - 2), min(len(gp), a2 + 1)): print(f"  go {i}: {gp[i][:160]!r}")
        for j in range(max(0, b1 - 2), min(len(cp), b2 + 1)): print(f"  c  {j}: {cp[j][:160]!r}")
from collections import Counter
mg, mc = Counter(ng), Counter(nc)
only_g, only_c = sum((mg - mc).values()), sum((mc - mg).values())
kinds = {}
for l in gp:
    k = l[:3].decode(errors="replace"); kinds[k] = kinds.get(k, 0) + 1
print(f"go lines={len(gp)} c lines={len(cp)} differing={diff} only_go={only_g} only_c={only_c} go_shutdown_race={race} max_time_delta_ms={maxdt} "
      f"kinds={ {k: v for k, v in kinds.items() if k in ('PKT', 'DNS', 'ERR')} }")
