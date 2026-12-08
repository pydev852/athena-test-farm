"""mitmdump addon for the ytpre research job (branch yt-preroll).

Records every HTTP flow like ytmitm.py (flows.jsonl, conns.jsonl, bodies/) and, depending on --set ytact, acts on ad
requests so the app's reaction can be measured:
  none     : pass everything (labelling only)
  ab_rst   : /youtubei/v1/player/ad_break  -> killed at once (HTTP/2 RST_STREAM INTERNAL_ERROR = fast error)
  ab_drop  : /youtubei/v1/player/ad_break  -> held forever, never answered (silent drop)
  am_rst   : googlevideo media whose UMP MEDIA_HEADER video id is not the video being watched -> killed
  am_drop  : same, held forever
  am2_rst / am2_drop : the FIRST ad media response passes (the ad starts), every later request for that ad stream is
             killed / held (an ad that fails mid-way)
googlevideo responses are buffered (not streamed) in every arm, so each one can be parsed (UMP parts, media headers,
NextRequestPolicy backoff, SABR errors, context updates) before it is forwarded. The id= of an ad stream is remembered,
so later requests for the same stream are acted on at request time.
The video being watched is read from the file given by --set ytcur (written by ytpre.py)."""
import gzip, json, os, time
from urllib.parse import urlsplit, parse_qsl
from mitmproxy import ctx

KEEP_BODY = ("youtubei.googleapis.com", "www.youtube.com", "m.youtube.com", "youtube.com", "googleads.g.doubleclick.net",
             "pubads.g.doubleclick.net", "pagead2.googlesyndication.com", "www.googleadservices.com", "ad.doubleclick.net",
             "redirector.googlevideo.com")


def uvar(b, i):
    x = b[i]
    if x < 0x80:
        return x, i + 1
    if x < 0xC0:
        return (x & 0x3F) + 64 * b[i + 1], i + 2
    if x < 0xE0:
        return (x & 0x1F) + 32 * (b[i + 1] + 256 * b[i + 2]), i + 3
    if x < 0xF0:
        return (x & 0x0F) + 16 * (b[i + 1] + 256 * (b[i + 2] + 256 * b[i + 3])), i + 4
    return int.from_bytes(b[i + 1:i + 5], "little"), i + 5


def ump(b):
    i, parts = 0, []
    try:
        while i < len(b):
            t, i = uvar(b, i)
            n, i = uvar(b, i)
            parts.append((t, b[i:i + n]))
            i += n
    except IndexError:
        pass
    return parts


def pvar(b, i):
    r = s = 0
    while True:
        x = b[i]; i += 1
        r |= (x & 0x7F) << s; s += 7
        if x < 0x80:
            return r, i


def pb(b):
    out, i = {}, 0
    try:
        while i < len(b):
            k, i = pvar(b, i)
            f, w = k >> 3, k & 7
            if w == 0:
                v, i = pvar(b, i)
            elif w == 2:
                n, i = pvar(b, i); v = b[i:i + n]; i += n
            elif w == 1:
                v = b[i:i + 8]; i += 8
            elif w == 5:
                v = b[i:i + 4]; i += 4
            else:
                break
            out.setdefault(f, []).append(v)
    except IndexError:
        pass
    return out


def s(v):
    return v.decode(errors="replace") if isinstance(v, (bytes, bytearray)) else v


def summarize(body):
    """UMP summary of a googlevideo response"""
    parts = ump(body)
    types, mh, pol, err, prot, ctxu, other = {}, [], [], [], [], [], {}
    for t, p in parts:
        types[t] = types.get(t, 0) + 1
        if t == 20:
            f = pb(p)
            mh.append({"vid": s(f.get(2, [b""])[0]), "itag": f.get(3, [None])[0], "init": f.get(8, [0])[0],
                       "seq": f.get(9, [None])[0], "start_ms": f.get(11, [None])[0], "dur_ms": f.get(12, [None])[0]})
        elif t == 35:
            f = pb(p)
            pol.append({"backoff_ms": f.get(4, [None])[0], "vreadahead": f.get(2, [None])[0],
                        "vid": s(f.get(8, [b""])[0]) if 8 in f else None})
        elif t == 44:
            f = pb(p)
            err.append({"type": s(f.get(1, [b""])[0]), "code": f.get(2, [None])[0]})
        elif t == 58:
            f = pb(p)
            prot.append({"status": f.get(1, [None])[0], "max_retries": f.get(2, [None])[0]})
        elif t == 57:
            f = pb(p)
            ctxu.append({"type": f.get(1, [None])[0], "scope": f.get(2, [None])[0], "len": len(f.get(3, [b""])[0])})
        elif t in (43, 45, 46):
            other.setdefault(str(t), []).append(p[:200].hex())
    vids = sorted({m["vid"] for m in mh if m["vid"]})
    return {"types": types, "vids": vids, "mh": mh[:6], "n_mh": len(mh), "policy": pol, "sabr_err": err, "prot": prot,
            "ctx": ctxu, "other": other}


class Yt:
    def __init__(self):
        self.n = 0
        self.ad_ids = {}  # googlevideo id= -> ad video id

    def load(self, loader):
        loader.add_option("ytout", str, "out/mitm", "output dir")
        loader.add_option("ytact", str, "none", "action arm")
        loader.add_option("ytcur", str, "/tmp/ytcur.txt", "file with the video id being watched")

    def running(self):
        os.makedirs(os.path.join(ctx.options.ytout, "bodies"), exist_ok=True)
        self.f = open(os.path.join(ctx.options.ytout, "flows.jsonl"), "a", buffering=1)
        self.c = open(os.path.join(ctx.options.ytout, "conns.jsonl"), "a", buffering=1)
        self.a = open(os.path.join(ctx.options.ytout, "actions.jsonl"), "a", buffering=1)

    def w(self, f, d):
        f.write(json.dumps(d, separators=(",", ":")) + "\n")

    def cur(self):
        try:
            return open(ctx.options.ytcur).read().strip()
        except OSError:
            return ""

    def act(self, flow, what, why, extra=None):
        """apply the arm's action: rst = kill now, drop = hold forever"""
        d = {"t": time.time(), "what": what, "why": why, "act": ctx.options.ytact, "host": flow.request.pretty_host,
             "path": urlsplit(flow.request.url).path, "cur": self.cur()}
        if extra:
            d.update(extra)
        flow.metadata["ytaction"] = ctx.options.ytact
        if ctx.options.ytact.endswith("_rst"):
            d["done"] = "kill"
            self.w(self.a, d)
            self.rec(flow, err="ytpre-kill")
            flow.kill()
        else:
            d["done"] = "hold"
            self.w(self.a, d)
            self.rec(flow, err="ytpre-hold")
            flow.intercept()

    # ---- connections ----
    def client_connected(self, client):
        self.w(self.c, {"ev": "cc", "t": time.time(), "cid": client.id, "peer": list(client.peername or [])})

    def tls_clienthello(self, data):
        self.w(self.c, {"ev": "hello", "t": time.time(), "cid": data.context.client.id, "sni": data.client_hello.sni,
                        "alpn": [a.decode(errors="replace") for a in (data.client_hello.alpn_protocols or [])]})

    def server_connect(self, data):
        """the runner has no IPv6: when the guest connected to an IPv6 literal, dial the TLS server name (IPv4) instead"""
        sv = data.server
        a = sv.address
        if a and ":" in str(a[0]):
            name = sv.sni or (data.client.sni if data.client else None)
            if name:
                sv.address = (name, a[1])
                self.w(self.c, {"ev": "v6map", "t": time.time(), "cid": data.client.id, "from": list(a), "to": name})

    def server_connected(self, data):
        sv = data.server
        self.w(self.c, {"ev": "sc", "t": time.time(), "cid": data.client.id, "sid": sv.id, "addr": list(sv.address or []),
                        "peer": list(sv.peername or []), "sni": sv.sni, "alpn": (sv.alpn or b"").decode(errors="replace")})

    def client_disconnected(self, client):
        self.w(self.c, {"ev": "cd", "t": time.time(), "cid": client.id})

    # ---- flows ----
    def request(self, flow):
        r = flow.request
        path = urlsplit(r.url).path
        a = ctx.options.ytact
        if a.startswith("ab_") and r.pretty_host == "youtubei.googleapis.com" and path.startswith("/youtubei/v1/player/ad_break"):
            self.act(flow, "ad_break", "path")
        elif a.startswith(("am_", "am2_")) and r.pretty_host.endswith("googlevideo.com"):
            q = dict(parse_qsl(urlsplit(r.url).query, keep_blank_values=True))
            ad = self.ad_ids.get(q.get("id"))
            if ad and ad != self.cur():
                self.act(flow, "ad_media", "known id", {"ad_vid": ad, "id": q.get("id")})

    def response(self, flow):
        if flow.metadata.get("ytaction"):
            return
        r = flow.request
        if r.pretty_host.endswith("googlevideo.com") and flow.response is not None and flow.response.raw_content:
            try:
                sm = summarize(flow.response.get_content(strict=False) or flow.response.raw_content)
            except Exception as e:  # noqa
                sm = {"err": str(e)}
            flow.metadata["ump"] = sm
            cur = self.cur()
            vids = sm.get("vids") or []
            if cur and vids and cur not in vids:
                q = dict(parse_qsl(urlsplit(r.url).query, keep_blank_values=True))
                if q.get("id"):
                    self.ad_ids[q["id"]] = vids[0]
                if ctx.options.ytact.startswith("am_"):
                    self.act(flow, "ad_media", "media header", {"ad_vid": vids[0], "id": q.get("id")})
                    return
        self.rec(flow)

    def error(self, flow):
        if flow.metadata.get("ytaction"):
            return
        self.rec(flow, err=str(flow.error))

    def rec(self, flow, err=None):
        self.n += 1
        r = flow.request
        u = urlsplit(r.url)
        q = parse_qsl(u.query, keep_blank_values=True)
        d = {"n": self.n, "cid": flow.client_conn.id, "c_t0": flow.client_conn.timestamp_start,
             "sid": flow.server_conn.id if flow.server_conn else None,
             "srv": list(flow.server_conn.peername or []) if flow.server_conn and flow.server_conn.peername else None,
             "sni": flow.client_conn.sni, "http": r.http_version, "m": r.method, "host": r.pretty_host, "path": u.path,
             "q": q, "t_req": r.timestamp_start, "t_req_end": r.timestamp_end, "req_len": len(r.raw_content or b""),
             "req_ct": r.headers.get("content-type"), "cur": self.cur(), "t_rec": time.time()}
        sp = flow.response
        if sp is not None and not err:
            d.update({"st": sp.status_code, "ct": sp.headers.get("content-type"), "t_resp": sp.timestamp_start,
                      "t_resp_end": sp.timestamp_end, "resp_len": len(sp.raw_content or b"")})
        if flow.metadata.get("ump"):
            d["ump"] = flow.metadata["ump"]
        if err:
            d["err"] = err
        keep = r.pretty_host in KEEP_BODY or "/youtubei/" in u.path or "/api/stats" in u.path or "/pagead" in u.path
        gv = r.pretty_host.endswith("googlevideo.com")
        if keep or gv:
            base = os.path.join(ctx.options.ytout, "bodies", f"{self.n:05d}")
            try:
                if r.raw_content:
                    with gzip.open(base + ".req.gz", "wb") as g:
                        g.write(r.get_content(strict=False) or r.raw_content)
                if sp is not None and sp.raw_content and not err:
                    body = sp.get_content(strict=False) or sp.raw_content
                    with gzip.open(base + ".resp.gz", "wb") as g:
                        g.write(body if keep else body[:65536])
                d["body"] = os.path.basename(base)
            except Exception as e:  # noqa
                d["body_err"] = str(e)
        self.w(self.f, d)


addons = [Yt()]
