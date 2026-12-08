#!/usr/bin/env python3
"""Main-thread breakdown of Athena in perfetto traces (runner side, pip package perfetto).

usage: uistrace.py OUT_DIR   (every traces/*.pftrace below it -> *.main.txt next to it)
"""
import glob, os, sys
from perfetto.trace_processor import TraceProcessor

PKG = "com.kin.athena"


def q(tp, sql):
    return list(tp.query(sql))


for f in glob.glob(os.path.join(sys.argv[1], "**", "*.pftrace"), recursive=True):
    out = []
    try:
        tp = TraceProcessor(trace=f)
        procs = q(tp, f"select upid, pid from process where name = '{PKG}' order by start_ts desc")
        if not procs:
            out.append("app not found")
        for p in procs[:1]:
            main = q(tp, f"select utid, tid from thread where upid = {p.upid} and tid = {p.pid}")
            utid = main[0].utid if main else None
            out.append(f"pid {p.pid}")
            st = q(tp, f"select state, sum(dur)/1e6 as ms from thread_state where utid = {utid} group by state order by ms desc")
            out.append("main thread state: " + ", ".join(f"{r.state} {r.ms:.0f} ms" for r in st))
            fr = q(tp, f"""select s.ts, s.dur/1e6 as ms from slice s join thread_track t on s.track_id = t.id
                         where t.utid = {utid} and s.name like 'Choreographer#doFrame%' order by s.dur desc limit 12""")
            out.append("slowest frames: " + ", ".join(f"{r.ms:.1f}" for r in fr))
            for r in fr[:8]:
                kids = q(tp, f"""select s.name, sum(s.dur)/1e6 as ms from slice s join thread_track t on s.track_id = t.id
                               where t.utid = {utid} and s.ts >= {r.ts} and s.ts < {r.ts} + {int(r.ms * 1e6)} and s.depth between 1 and 4
                               group by s.name order by ms desc limit 8""")
                out.append(f"  {r.ms:.1f} ms: " + "; ".join(f"{k.name[:60]} {k.ms:.1f}" for k in kids))
            for label, cond in (("main thread", f"t.utid = {utid}"),
                                ("RenderThread", f"t.utid in (select utid from thread where upid = {p.upid} and name = 'RenderThread')"),
                                ("other app threads", f"t.utid in (select utid from thread where upid = {p.upid}) and t.utid != {utid} "
                                                      f"and t.utid not in (select utid from thread where upid = {p.upid} and name = 'RenderThread')")):
                rows = q(tp, f"""select s.name as name, sum(s.dur)/1e6 as ms, count(*) as n, max(s.dur)/1e6 as mx
                               from slice s join thread_track t on s.track_id = t.id where {cond}
                               group by s.name order by ms desc limit 40""")
                out.append(f"\n{label}: slices by total ms (count, max)")
                out += [f"  {r.ms:8.1f}  n={r.n:<5d} max {r.mx:6.1f}  {r.name[:100]}" for r in rows]
            cpu = q(tp, f"""select thread.name as name, thread.tid as tid, sum(sched.dur)/1e6 as ms from sched join thread using(utid)
                          where thread.upid = {p.upid} group by utid order by ms desc limit 15""")
            out.append("\napp threads by CPU ms: " + ", ".join(f"{r.name}({r.tid}) {r.ms:.0f}" for r in cpu))
        tp.close()
    except Exception as e:
        out.append(f"error: {e!r}")
    open(f.replace(".pftrace", ".main.txt"), "w").write("\n".join(out) + "\n")
    print(f, "\n".join(out[:6]))
