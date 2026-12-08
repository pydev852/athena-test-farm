#!/usr/bin/env python3
"""YouTube app (official, logged out): block ad-related hosts in different ways and watch what the app falls back to.
One emulator job runs a list of conditions one after another; each condition = fresh YouTube data (pm clear) + the same
videos. Evidence per condition: screenshots, view ids of the top activity, uiautomator dumps, media session state, logcat,
a packet capture of all interfaces (ytcap), the runner-side DNS log (ytdns), iptables counters, CPU time of YouTube.

usage: ytblock.py --conds C1,C2,... --yt YT.apk --athena ATHENA.apk --videos data/ytblock/videos.txt --groups data/ytblock/groups.json
                  --out DIR --dnsctl FILE --dnslog FILE [--watch 60]

A condition is parts joined by '+':
  base                       nothing blocked (DNS still goes through ytdns, pass-through)
  dns:<mode>:<group>         ytdns answers the group's names with <mode> (nx nodata zero servfail refused timeout rst drop unreach)
  quic:<reject|drop>         iptables: YouTube's UDP 443 rejected (ICMP port unreachable) or dropped
  athena:<group>             Athena (VPN mode) with a custom block list = the group's names; 'athena:none' = VPN, no list
"""
import argparse, base64, collections, gzip, io, json, os, re, shlex, subprocess, sys, threading, time

ap = argparse.ArgumentParser()
ap.add_argument("--conds", required=True)
ap.add_argument("--yt", required=True)
ap.add_argument("--athena")
ap.add_argument("--videos", required=True)
ap.add_argument("--groups", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--dnsctl", required=True)
ap.add_argument("--dnslog", required=True)
ap.add_argument("--dnsport", default="5454")
ap.add_argument("--watch", type=int, default=60)
ap.add_argument("--reps", type=int, default=2)
ap.add_argument("--cap", default="scripts/ytcap")
A = ap.parse_args()

YT = "com.google.android.youtube"
ATH = "com.kin.athena.debug"
ATH_R = ATH + "/com.kin.athena.service.utils.receiver.TestControlReceiver"
OUT = os.path.abspath(A.out)
os.makedirs(OUT, exist_ok=True)
TL = open(os.path.join(OUT, "timeline.txt"), "a")
GROUPS = json.load(open(A.groups))
VIDEOS = [l.split("#")[0].strip() for l in open(A.videos) if l.split("#")[0].strip()]
SUM = {"conds": {}, "api": os.environ.get("FARM_API"), "run": os.environ.get("GITHUB_RUN_ID")}
SINKS = {"203.0.113.1": "rst", "203.0.113.2": "drop", "203.0.113.3": "unreach"}
AD_ID = re.compile(r"(?:^|[/_])(ad|ads)(?:_|$)|skip|sponsor|advertis|instream|ad_badge|adbadge|ad_progress|ad_countdown|"
                   r"ad_text|ad_title|ad_cta|player_overlay_ad|visit_advertiser", re.I)
AD_TXT = re.compile(r"^(skip|skip ad|skip ads|sponsored|ad|visit advertiser|stop ads|my ad center|why this ad\??)$|"
                    r"\bad \d+ of \d+\b|^ad ?[·•]|skip ad", re.I)
CARD_TXT = re.compile(r"^Sponsored - ", re.I)
PROG = re.compile(r"(?:(\d+) hours? )?(\d+) minutes? (\d+) seconds? of (?:(\d+) hours? )?(\d+) minutes? (\d+) seconds?")


def prog(txt):
    for x in txt:
        m = PROG.search(x)
        if m:
            g = [int(v or 0) for v in m.groups()]
            return g[0] * 3600 + g[1] * 60 + g[2], g[3] * 3600 + g[4] * 60 + g[5]
    return None
BOT_TXT = re.compile(r"confirm you.re not a bot|not a bot", re.I)
ALWAYS_IDS = {"ad_details_container_layout", "ads_additional_view_container"}
ERR_TXT = re.compile(r"something went wrong|an error occurred|tap to retry|playback error|you're offline|no connection|"
                     r"check your network|connect to the internet|try again|video unavailable|this video isn't available|"
                     r"content isn't available|sign in to confirm", re.I)


def log(msg):
    l = f"{time.time():.3f} {time.strftime('%H:%M:%S')} {msg}"
    print(l, flush=True)
    TL.write(l + "\n"); TL.flush()


def adb(cmd, to=40):
    try:
        r = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL,
                           errors="replace")
        return (r.stdout + r.stderr).replace("\r", "").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def root(cmd, to=60):
    return adb(f"su 0 sh -c {shlex.quote(cmd)}", to)


def adbx(args, to=120, out=None):
    try:
        if out:
            with open(out, "wb") as f:
                return subprocess.run(["adb"] + args, stdout=f, stderr=subprocess.DEVNULL, timeout=to, stdin=subprocess.DEVNULL).returncode
        r = subprocess.run(["adb"] + args, capture_output=True, text=True, timeout=to, stdin=subprocess.DEVNULL, errors="replace")
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def adbbin(args, to=30):
    try:
        return subprocess.run(["adb"] + args, capture_output=True, timeout=to, stdin=subprocess.DEVNULL).stdout
    except subprocess.TimeoutExpired:
        return b""


def focus():
    return adb("dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")


def pkg_uid(pkg):
    m = re.search(rf"package:{re.escape(pkg)} uid:(\d+)", adb(f"pm list packages -U {pkg} 2>/dev/null"))
    return m.group(1) if m else None


def pid(pkg):
    o = adb(f"pidof {pkg}")
    return o.split()[0] if o and o.split()[0].isdigit() else None


def cpu_ticks(p):
    if not p:
        return None
    o = adb(f"cat /proc/{p}/stat")
    try:
        f = o[o.rindex(")") + 2:].split()
        return int(f[11]) + int(f[12])
    except Exception:
        return None


def uidump(path):
    o = adb("uiautomator dump --compressed /sdcard/ui.xml >/dev/null 2>&1; cat /sdcard/ui.xml; rm -f /sdcard/ui.xml", 12)
    if path and o and o != "TIMEOUT":
        open(path, "w").write(o + "\n")
    nodes = []
    for m in re.finditer(r"<node ([^>]*?)/?>", o or ""):
        a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
        b = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if b:
            a["b"] = tuple(int(v) for v in b.groups()); nodes.append(a)
    return nodes, ("<hierarchy" in (o or ""))


def find(nodes, texts):
    for t in texts:
        for n in nodes:
            for k in ("text", "content-desc"):
                if n.get(k, "").strip().lower() == t.lower():
                    return n, t
    return None, None


def tap(n, why, want=YT):
    f = focus()
    if want not in f:
        log(f"REFUSE tap {why}: focus={f}"); return False
    x1, y1, x2, y2 = n["b"]
    adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}")
    log(f"TAP {why} at {(x1 + x2) // 2},{(y1 + y2) // 2}")
    return True


def top_ids():
    """visible view ids of the top activity (dumpsys activity top), no idle state needed"""
    o = adb("dumpsys activity top 2>/dev/null", 25)
    parts = re.split(r"(?m)^(?=\s*TASK |\s*ACTIVITY )", o)
    o = "\n".join(l for pt in parts if re.match(r"\s*ACTIVITY " + re.escape(YT), pt) for l in pt.splitlines() if ":id/" in l)
    ids = []
    for l in o.splitlines():
        m = re.search(r"\{\S+ ([VIG])[^ ]* [^ ]* (-?\d+),(-?\d+)-(-?\d+),(-?\d+)(?: #\w+)? (?:app|android):id/(\w+)", l)
        if m:
            ids.append((m.group(1), m.group(6), int(m.group(4)) - int(m.group(2)), int(m.group(5)) - int(m.group(3)),
                        len(l) - len(l.lstrip())))
    return ids, o


def media():
    o = adb("dumpsys media_session 2>/dev/null", 20)
    i = o.find(f"package={YT}")
    if i < 0:
        return {}
    s = o[i:i + 3000]
    d = {}
    m = re.search(r"state=PlaybackState \{state=(\w+)\((\d+)\)?, position=(-?\d+), buffered position=(-?\d+), speed=([\d.]+), updated=(\d+)", s) \
        or re.search(r"state=PlaybackState \{state=(\d+), position=(-?\d+), buffered position=(-?\d+), speed=([\d.]+), updated=(\d+)", s)
    if m:
        g = m.groups()
        if len(g) == 6:
            d.update(state=g[1] or g[0], pos=int(g[2]), buf=int(g[3]), speed=float(g[4]), upd=int(g[5]))
        else:
            d.update(state=g[0], pos=int(g[1]), buf=int(g[2]), speed=float(g[3]), upd=int(g[4]))
    m = re.search(r"metadata: size=(\d+), description=([^\n]*)", s)
    if m:
        d["meta"] = m.group(2)[:200]
    m = re.search(r"active=(\w+)", s)
    if m:
        d["active"] = m.group(1)
    return d


def shot_stats(png, path):
    """player region brightness; saves a small JPEG"""
    try:
        from PIL import Image, ImageStat
        im = Image.open(io.BytesIO(png)).convert("RGB")
        w, h = im.size
        top = int(h * 0.04); ph = int(w * 9 / 16)
        reg = im.crop((0, top, w, top + ph)).convert("L")
        st = ImageStat.Stat(reg)
        im.resize((w // 2, h // 2)).save(path, "JPEG", quality=60)
        return {"mean": round(st.mean[0], 1), "sd": round(st.stddev[0], 1)}
    except Exception as e:
        return {"err": str(e)[:80]}


def ocr(path):
    try:
        r = subprocess.run(["tesseract", path, "-", "--psm", "11"], capture_output=True, text=True, timeout=20)
        return " ".join(r.stdout.split())[:600]
    except Exception:
        return ""


# ---------------- conditions ----------------
def ipt(args, v6=True):
    r = root("iptables -w " + args)
    if v6:
        root("ip6tables -w " + args.replace("--reject-with icmp-port-unreachable", "--reject-with icmp6-port-unreachable")
             .replace("--reject-with icmp-host-unreachable", "--reject-with icmp6-addr-unreachable"))
    return r


def base_net():
    """DNS of the whole guest to ytdns, DoT off, sinkhole addresses handled; done once"""
    adb("settings put global private_dns_mode off")
    for proto in ("udp", "tcp"):
        r = root(f"iptables -w -t nat -I OUTPUT -o wlan0 -p {proto} --dport 53 ! -d 10.0.2.2 -j DNAT --to-destination 10.0.2.2:{A.dnsport}; "
                 f"iptables -w -t nat -I OUTPUT -o eth0 -p {proto} --dport 53 ! -d 10.0.2.2 -j DNAT --to-destination 10.0.2.2:{A.dnsport}")
        log(f"DNAT {proto} 53 -> ytdns: {r[-200:]}")
        root(f"ip6tables -w -I OUTPUT -p {proto} --dport 53 -j REJECT")
    root("iptables -w -N ytsink; iptables -w -I OUTPUT -j ytsink")
    root("iptables -w -A ytsink -d 203.0.113.1 -p tcp -j REJECT --reject-with tcp-reset")
    root("iptables -w -A ytsink -d 203.0.113.1 -j REJECT --reject-with icmp-port-unreachable")
    root("iptables -w -A ytsink -d 203.0.113.2 -j DROP")
    root("iptables -w -A ytsink -d 203.0.113.3 -j REJECT --reject-with icmp-host-unreachable")
    root("iptables -w -N ytquic; iptables -w -I OUTPUT -j ytquic; ip6tables -w -N ytquic; ip6tables -w -I OUTPUT -j ytquic")
    log("iptables:\n" + root("iptables -w -S OUTPUT; iptables -w -S ytsink; iptables -w -t nat -S OUTPUT"))


DNSCUR = {}


def set_dns(mode, names, tag, arm=None):
    tmp = A.dnsctl + ".tmp"
    DNSCUR.update(mode=mode, names=names, tag=tag, arm=arm)
    json.dump({"mode": mode, "names": names, "tag": tag, "arm": arm}, open(tmp, "w")); os.replace(tmp, A.dnsctl)


def arm_dns():
    """for '@firstgv': the next media host asked for is the one blocked"""
    if any(x.startswith("@firstgv") for x in (DNSCUR.get("names") or [])):
        set_dns(DNSCUR["mode"], DNSCUR["names"], DNSCUR["tag"], time.time())


def counters():
    return root("iptables -w -L ytsink -v -n -x; iptables -w -L ytquic -v -n -x; ip6tables -w -L ytquic -v -n -x; "
                "iptables -w -t nat -L OUTPUT -v -n -x | head -8")


def athena_on(names, tag):
    """custom block list for Athena: see athena_setup()"""
    return ATHENA_HOOK(names, tag) if ATHENA_HOOK else "no athena hook"


def athena_off():
    if ATHENA_OFF:
        ATHENA_OFF()


ATHENA_HOOK = None
ATHENA_OFF = None


def apply(cond, uid):
    set_dns("pass", [], cond)
    root("iptables -w -F ytquic; ip6tables -w -F ytquic")
    desc = []
    ath = None
    for part in cond.split("+"):
        p = part.split(":")
        if p[0] == "base":
            desc.append("nothing blocked")
        elif p[0] == "dns":
            names = GROUPS[p[2]]
            set_dns(p[1], names, cond); desc.append(f"ytdns {p[1]} for group {p[2]} ({len(names)} names)")
        elif p[0] == "quic":
            j = "REJECT --reject-with icmp-port-unreachable" if p[1] == "reject" else "DROP"
            ipt(f"-A ytquic -m owner --uid-owner {uid} -p udp --dport 443 -j {j}")
            desc.append(f"YouTube UDP 443 {p[1]}")
        elif p[0] == "athena":
            ath = [] if p[1] == "none" else GROUPS[p[1]]
            desc.append(f"Athena VPN, custom list = group {p[1]} ({len(ath)} names)")
        else:
            raise SystemExit("bad condition " + cond)
    if ath is not None:
        desc.append("athena: " + str(athena_on(ath, cond)))
    else:
        athena_off()
    return desc


# ---------------- YouTube ----------------
DISMISS = ["No thanks", "NO THANKS", "Not now", "NOT NOW", "Dismiss", "DISMISS", "Got it", "GOT IT", "Maybe later", "Close",
           "Allow", "Don't allow", "Continue", "OK", "Accept all", "Reject all", "Skip", "Not interested", "Cancel"]


def yt_start(cdir):
    adb(f"am force-stop {YT}")
    adb(f"pm clear {YT}")
    for p in ("android.permission.POST_NOTIFICATIONS",):
        adb(f"pm grant {YT} {p}")
    o = adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30)
    time.sleep(14)
    for i in range(6):
        f = focus()
        nodes, ok = uidump(os.path.join(cdir, f"start-ui-{i}.xml"))
        png = adbbin(["exec-out", "screencap", "-p"])
        shot_stats(png, os.path.join(cdir, f"start-{i}.jpg"))
        texts = [n.get("text") or n.get("content-desc") for n in nodes if n.get("text") or n.get("content-desc")]
        log(f"start {i} focus={f} texts={texts[:30]}")
        if YT not in f and "permissioncontroller" not in f:
            adb(f"monkey -p {YT} -c android.intent.category.LAUNCHER 1", 30); time.sleep(6); continue
        if "permissioncontroller" in f:
            n, t = find(nodes, ["Allow", "Don't allow"])
            if n:
                x1, y1, x2, y2 = n["b"]; adb(f"input tap {(x1 + x2) // 2} {(y1 + y2) // 2}"); log("TAP permission " + t)
            time.sleep(2); continue
        n, t = find(nodes, DISMISS)
        if n:
            tap(n, "dismiss " + t); time.sleep(3); continue
        if any(x for x in texts if re.search(r"search|home|shorts|subscriptions|you", x or "", re.I)):
            break
        time.sleep(3)


def watch(cdir, vi, vid, cond):
    url = "https://www.youtube.com/watch?v=" + vid.replace("&t=", "&t=")
    tag = f"v{vi:02d}"
    p0 = pid(YT); c0 = cpu_ticks(p0)
    t0 = time.time()
    arm_dns()
    o = adb(f"am start -W -a android.intent.action.VIEW -d {shlex.quote(url)} -p {YT}", 40)
    time.sleep(1.5)
    f = focus()
    if YT not in f:
        v, _, t = vid.partition("&t=")
        o += " | retry vnd.youtube: " + adb(f"am start -W -a android.intent.action.VIEW -d {shlex.quote('vnd.youtube:' + v + ('?t=' + t if t else ''))} -p {YT}", 40)
        f = focus()
    log(f"{cond} {tag} {vid}: start {o.splitlines()[-1] if o else ''} focus={f}")
    samples = []
    k = 0
    deadline = t0 + A.watch
    hard = t0 + A.watch + 60
    ad_last = None
    while True:
        now = time.time()
        if now > hard or (now > deadline and (ad_last is None or now - ad_last > 8)):
            break
        k += 1
        s = {"t": round(now - t0, 1)}
        if k % 2 == 1:
            png = adbbin(["exec-out", "screencap", "-p"])
            jp = os.path.join(cdir, f"{tag}-{k:03d}.jpg")
            s["img"] = shot_stats(png, jp)
        else:
            s["img"] = {}
        ids, raw = top_ids()
        vis = [i for i in ids if i[0] == "V" and i[2] > 0 and i[3] > 0]
        s["ad_ids"] = sorted({i[1] for i in vis if AD_ID.search(i[1]) and i[1] not in ALWAYS_IDS})
        s["n_ids"] = len(ids)
        if k <= 2 or s["ad_ids"]:
            open(os.path.join(cdir, f"{tag}-{k:03d}-ids.txt"), "w").write(raw)
        s["media"] = media()
        if k == 3 and vi < 2:
            open(os.path.join(cdir, f"{tag}-media.txt"), "w").write(adb("dumpsys media_session", 20))
        if True:
            nodes, ok = uidump(os.path.join(cdir, f"{tag}-{k:03d}-ui.xml"))
            txt = [(n.get("text") or n.get("content-desc") or "").strip() for n in nodes]
            txt = [x for x in txt if x]
            s["ui_ok"] = ok
            s["ad_txt"] = [x for x in txt if AD_TXT.search(x)][:8]
            s["err_txt"] = [x for x in txt if ERR_TXT.search(x)][:5]
            s["bot"] = any(BOT_TXT.search(x) for x in txt)
            s["card"] = any(CARD_TXT.search(x) for x in txt)
            s["prog"] = prog(txt)
            s["texts"] = txt[:40]
            s["ui_ids"] = sorted({n.get("resource-id", "").split("/")[-1] for n in nodes if AD_ID.search(n.get("resource-id", "").split("/")[-1] or "-")} - ALWAYS_IDS)[:20]
        s["focus"] = focus()[-90:]
        if s["ad_ids"] or s.get("ad_txt") or s.get("ui_ids"):
            ad_last = time.time()
        if s.get("prog") and s["prog"][1] >= 120 and s["prog"][0] >= 40 and now - t0 > 30 and not (s["ad_ids"] or s.get("ad_txt")):
            samples.append(s); break
        samples.append(s)
        time.sleep(0.5)
    p1 = pid(YT); c1 = cpu_ticks(p1)
    r = {"vid": vid, "t0": t0, "dur": round(time.time() - t0, 1), "samples": samples, "pid0": p0, "pid1": p1,
         "cpu_s": (c1 - c0) / 100 if c0 is not None and c1 is not None and p0 == p1 else None}
    ad_k = [x["t"] for x in samples if x["ad_ids"] or x.get("ad_txt") or x.get("ui_ids")]
    r["ad_first"] = ad_k[0] if ad_k else None
    r["ad_last"] = ad_k[-1] if ad_k else None
    pl = [x for x in samples if x["media"].get("state") in ("3", "PLAYING")]
    r["playing_samples"] = len(pl)
    pos = [x["media"]["pos"] for x in samples if "pos" in x["media"]]
    r["pos_max"] = max(pos) if pos else None
    r["errors"] = sorted({e for x in samples for e in x.get("err_txt", [])})
    r["black_samples"] = sum(1 for x in samples if x["img"].get("mean", 99) < 8 and x["img"].get("sd", 99) < 6)
    r["crash"] = p0 != p1
    r["bot"] = sum(1 for x in samples if x.get("bot"))
    r["ad_txt_all"] = sorted({e for x in samples for e in x.get("ad_txt", [])})[:12]
    r["ad_ids_all"] = sorted({e for x in samples for e in x["ad_ids"]})[:12]
    pr = [(x["t"], x["prog"]) for x in samples if x.get("prog")]
    r["prog"] = pr
    durs = collections.Counter(p[1] for _, p in pr)
    cdur = max(durs) if durs else None
    r["content_dur"] = cdur
    r["inplayer_ad_t"] = [x["t"] for x in samples if x["ad_ids"] or x.get("ad_txt") or (x.get("prog") and cdur and x["prog"][1] != cdur)]
    r["ad_durs"] = sorted({p[1] for _, p in pr if p[1] != cdur})
    cp = [(t, p[0]) for t, p in pr if p[1] == cdur]
    r["content_first"] = cp[0] if cp else None
    r["content_last"] = cp[-1] if cp else None
    r["card"] = sum(1 for x in samples if x.get("card"))
    log(f"{cond} {tag}: INPLAYER_AD={len(r['inplayer_ad_t'])} ad_durs={r['ad_durs']} content={r['content_first']}->{r['content_last']} of {cdur} card={r['card']}")
    log(f"{cond} {tag}: ad_first={r['ad_first']} ad_last={r['ad_last']} playing={r['playing_samples']}/{len(samples)} "
        f"pos_max={r['pos_max']} black={r['black_samples']} bot={r['bot']} adtxt={r['ad_txt_all']} adids={r['ad_ids_all']} err={r['errors']} cpu={r['cpu_s']} metas={sorted({x['media'].get('meta','')[:60] for x in samples})[:4]}")
    return r


def run_cond(cond, uid):
    cname = re.sub(r"[^A-Za-z0-9_.+-]", "_", cond.replace(":", "-"))
    cdir = os.path.join(OUT, cname); os.makedirs(cdir, exist_ok=True)
    log(f"===== condition {cond}")
    desc = apply(cond, uid)
    log(f"applied: {desc}")
    adb("logcat -c")
    root("pkill -INT ytcap; rm -f /data/local/tmp/cap.pcap")
    root("nohup /data/local/tmp/ytcap /data/local/tmp/cap.pcap 700 >/data/local/tmp/ytcap.log 2>&1 &")
    tstart = time.time()
    res = {"cond": cond, "desc": desc, "t_start": tstart, "videos": []}
    for rp in range(A.reps):
        yt_start(cdir)
        for i, v in enumerate(VIDEOS):
            try:
                x = watch(cdir, rp * 10 + i, v, cond); x["rep"] = rp
                res["videos"].append(x)
            except Exception as e:
                log(f"watch error {v}: {e}")
    # idle: home screen, does YouTube keep retrying?
    adb("input keyevent KEYCODE_HOME")
    ti = time.time(); p = pid(YT); c0 = cpu_ticks(p)
    time.sleep(60)
    c1 = cpu_ticks(pid(YT))
    res["idle"] = {"t0": ti, "t1": time.time(), "cpu_s": (c1 - c0) / 100 if c0 is not None and c1 is not None else None}
    res["t_end"] = time.time()
    res["counters"] = counters()
    root("pkill -INT ytcap"); time.sleep(2)
    root("chmod 644 /data/local/tmp/cap.pcap")
    adbx(["pull", "/data/local/tmp/cap.pcap", os.path.join(cdir, "cap.pcap")], 300)
    try: os.chmod(os.path.join(cdir, "cap.pcap"), 0o644)
    except Exception: pass
    res["ytcap"] = root("cat /data/local/tmp/ytcap.log")
    lc = adbbin(["logcat", "-d", "-b", "main,system,crash,events"], 120)
    with gzip.open(os.path.join(cdir, "logcat.txt.gz"), "wb") as f:
        f.write(lc)
    res["dumpsys_yt_net"] = adb(f"dumpsys netstats --uid {uid} 2>/dev/null | tail -20")
    if cond.startswith("athena") or "+athena" in cond:
        res["athena"] = ATHENA_EXPORT(cname, cdir) if ATHENA_EXPORT else None
    json.dump(res, open(os.path.join(cdir, "result.json"), "w"), indent=1)
    SUM["conds"][cond] = {"desc": desc, "videos": [{k: v for k, v in x.items() if k != "samples"} for x in res["videos"]],
                          "idle": res["idle"]}
    json.dump(SUM, open(os.path.join(OUT, "summary.json"), "w"), indent=1)


ATHENA_EXPORT = None


def main():
    log(f"conds={A.conds} videos={VIDEOS}")
    adbx(["root"], 30); time.sleep(3); adbx(["wait-for-device"], 60)
    log("whoami " + adb("id"))
    adb("svc power stayon true; settings put system screen_off_timeout 1800000; svc data disable")
    adb("wm size 720x1600; wm density 280")
    adb("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
    log("chrome off: " + adb("pm disable-user --user 0 com.android.chrome"))
    adbx(["push", A.cap, "/data/local/tmp/ytcap"]); root("chmod 755 /data/local/tmp/ytcap")
    log("links " + adb("ip -o link | cut -c1-80"))
    SUM["links"] = adb("ip -o link")
    drop_system_yt()
    log("install yt: " + adbx(["install", "-r", "-g", A.yt], 600)[-300:])
    uid = pkg_uid(YT)
    log(f"yt uid {uid} version " + adb(f"dumpsys package {YT} | grep -m2 -E 'versionName|versionCode'"))
    SUM["yt"] = adb(f"dumpsys package {YT} | grep -m2 -E 'versionName|versionCode'")
    if A.athena:
        athena_setup()
    base_net()
    # does the guest's DNS reach ytdns?
    set_dns("zero", ["ytblock-probe.example.com"], "probe")
    pr = adb("ping -c1 -W3 ytblock-probe.example.com 2>&1 | head -2; ping -c1 -W3 www.youtube.com | head -2")
    log("dns probe: " + pr)
    SUM["dns_probe_ok"] = "(0.0.0.0)" in pr or "(127.0.0.1)" in pr
    set_dns("pass", [], "")
    for c in A.conds.split(","):
        try:
            run_cond(c.strip(), uid)
        except Exception as e:
            import traceback
            log(f"condition {c} failed: {traceback.format_exc()}")
    athena_off()
    log("done")


ATH_URL = "https://athena-test.invalid/yt-block.txt"


def ath_bc(action, extra="", to=40):
    return adb(f"am broadcast --include-stopped-packages -n {ATH_R} -a com.kin.athena.test.{action} {extra}", to)


def ath_status():
    ath_bc("STATUS")
    try:
        return json.loads(root(f"cat /data/data/{ATH}/files/test/status.json"))
    except Exception:
        return {}


def ath_wait(what, to=180):
    t = time.time(); st = {}
    while time.time() - t < to:
        st = ath_status()
        s = st.get("set") or {}
        if s.get("state") in ("done", "failed") and (st.get("vpn") or {}).get("status") in ("ONLINE", None) or s.get("state") == "failed":
            break
        time.sleep(3)
    log(f"athena {what}: set={json.dumps(st.get('set'))[:400]} vpn={st.get('vpn')} rules={json.dumps(st.get('rules'))[:200]} notReady={st.get('notReady')}")
    return st


def ath_put(rel, local):
    tmp = "/data/local/tmp/ath-put"
    adbx(["push", local, tmp], 60)
    dd = f"/data/data/{ATH}"
    own = root(f"stat -c %u:%g {dd}")
    return root(f"cp {tmp} {dd}/{rel} && chown {own} {dd}/{rel} && chmod 660 {dd}/{rel} && restorecon {dd}/{rel}; rm -f {tmp}; ls -lnZ {dd}/{rel}")


def drop_system_yt():
    """the image's own YouTube (old system app, other signature) hidden under a tmpfs + framework restart (from yt-timing)"""
    path = adb(f"pm path {YT}").replace("package:", "").strip()
    log(f"system YouTube at {path!r}")
    if not path.startswith(("/system", "/product", "/vendor", "/system_ext")):
        return
    d = os.path.dirname(path.splitlines()[0])
    log("hide: " + root(f"mount -t tmpfs tmpfs {d} && ls -la {d}; stop; sleep 2; start", 60))
    t = time.time(); time.sleep(10)
    while time.time() - t < 240:
        if adb("pm path android", 10).startswith("package:") and "mCurrentFocus" in focus():
            break
        time.sleep(3)
    time.sleep(10)
    log(f"framework back after {time.time() - t:.0f}s, YouTube now: {adb(f'pm path {YT}')!r}")
    adb("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; svc power stayon true")


def athena_setup():
    log("install athena: " + adbx(["install", "-r", "-g", A.athena], 300)[-200:])
    adb(f"appops set {ATH} ACTIVATE_VPN allow")
    adb(f"dumpsys deviceidle whitelist +{ATH}")
    log("athena first SET: " + ath_bc("SET", "--es lists none --ez vpn false"))
    ath_wait("first SET (no VPN)")
    global ATHENA_HOOK, ATHENA_OFF, ATHENA_EXPORT
    ATHENA_HOOK = athena_lists
    ATHENA_OFF = lambda: log("athena off: " + ath_bc("SET", "--es lists none --ez vpn false")[-200:]) or ath_wait("off", 60)
    ATHENA_EXPORT = athena_export


def athena_lists(names, tag):
    """custom list = names (one per line, '*.x' = x and subdomains), loaded by a SET, VPN (re)started"""
    from urllib.parse import quote
    adb(f"am force-stop {ATH}")
    lf = os.path.join(OUT, "ath-list.txt")
    open(lf, "w").write("\n".join(names or ["ytblock-probe.example.com"]) + "\n")
    r1 = ath_put("files/" + quote(ATH_URL, safe=""), lf)
    hj = os.path.join(OUT, "ath-hosts.json")
    try:
        c = json.loads(root(f"cat /data/data/{ATH}/files/hosts.json"))
    except Exception:
        c = {}
    h = c.setdefault("hosts", {}); h["enabled"] = True
    it = h.setdefault("items", []); it[:] = [i for i in it if i.get("location") != ATH_URL]
    it.append({"title": "yt-block", "location": ATH_URL, "state": "DENY"})
    json.dump(c, open(hj, "w"))
    r2 = ath_put("files/hosts.json", hj)
    log(f"athena list put: {r1[-150:]} | {r2[-150:]}")
    log("athena SET: " + ath_bc("SET", "--es lists none --ez vpn true --ez restart true")[-200:])
    st = ath_wait("SET custom list")
    time.sleep(3)
    ath_bc("CLEAR_LOG")
    vpn = adb("dumpsys connectivity | grep -c 'VPN'")
    return {"set": (st.get("set") or {}).get("state"), "vpn": st.get("vpn"), "rules": st.get("rules"),
            "notReady": st.get("notReady"), "vpn_lines": vpn}


def athena_export(cname, cdir):
    n = re.sub(r"[^A-Za-z0-9._-]", "_", cname)[:60]
    o = ath_bc("EXPORT_LOG", f"--es name {n} --ez all true", 60)
    for _ in range(30):
        if (ath_status().get("export") or {}).get("state") == "done" or '"state":"done"' in o:
            break
        time.sleep(2)
    adbx(["exec-out", "su", "0", "cat", f"/data/data/{ATH}/files/test/{n}.jsonl"], 120, os.path.join(cdir, "athena.jsonl"))
    return o[-300:]


if __name__ == "__main__":
    main()
