"""mitmdump addon for the ytads research job: one JSON line per HTTP flow (flows.jsonl) with the connection facts a VPN
could see (server address, SNI, connection start, bytes) and the plaintext facts used to label it (URL, query, sizes).
Bodies of youtubei / ad endpoints are kept gzipped in bodies/. googlevideo responses are streamed and only counted."""
import gzip, json, os, time
from urllib.parse import urlsplit, parse_qsl
from mitmproxy import ctx

KEEP_BODY = ("youtubei.googleapis.com", "www.youtube.com", "m.youtube.com", "youtube.com", "googleads.g.doubleclick.net",
             "pubads.g.doubleclick.net", "pagead2.googlesyndication.com", "www.googleadservices.com", "ad.doubleclick.net",
             "s0.2mdn.net", "imasdk.googleapis.com", "redirector.googlevideo.com")


class Yt:
    def __init__(self):
        self.n = 0
        self.f = None

    def load(self, loader):
        loader.add_option("ytout", str, "out/mitm", "output dir")

    def running(self):
        os.makedirs(os.path.join(ctx.options.ytout, "bodies"), exist_ok=True)
        self.f = open(os.path.join(ctx.options.ytout, "flows.jsonl"), "a", buffering=1)
        self.c = open(os.path.join(ctx.options.ytout, "conns.jsonl"), "a", buffering=1)

    def w(self, f, d):
        f.write(json.dumps(d, separators=(",", ":")) + "\n")

    def client_connected(self, client):
        self.w(self.c, {"ev": "cc", "t": time.time(), "cid": client.id, "peer": list(client.peername or [])})

    def tls_clienthello(self, data):
        self.w(self.c, {"ev": "hello", "t": time.time(), "cid": data.context.client.id, "sni": data.client_hello.sni,
                        "alpn": [a.decode(errors="replace") for a in (data.client_hello.alpn_protocols or [])]})

    def server_connected(self, data):
        s = data.server
        self.w(self.c, {"ev": "sc", "t": time.time(), "cid": data.client.id, "sid": s.id, "addr": list(s.address or []),
                        "peer": list(s.peername or []), "sni": s.sni, "alpn": (s.alpn or b"").decode(errors="replace")})

    def client_disconnected(self, client):
        self.w(self.c, {"ev": "cd", "t": time.time(), "cid": client.id})

    def responseheaders(self, flow):
        h = flow.request.pretty_host
        if "googlevideo.com" in h or "ytimg.com" in h or "ggpht.com" in h:
            box = flow.metadata.setdefault("ytbytes", [0, None, None, bytearray()])

            def cnt(chunk, box=box):
                if chunk:
                    now = time.time()
                    box[0] += len(chunk)
                    if len(box[3]) < 32768:
                        box[3] += chunk[:32768 - len(box[3])]
                    if box[1] is None:
                        box[1] = now
                    box[2] = now
                return chunk
            flow.response.stream = cnt

    def response(self, flow):
        self.rec(flow)

    def error(self, flow):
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
             "req_ct": r.headers.get("content-type"), "ua": r.headers.get("user-agent")}
        s = flow.response
        if s is not None:
            d.update({"st": s.status_code, "ct": s.headers.get("content-type"), "t_resp": s.timestamp_start,
                      "t_resp_end": s.timestamp_end, "cl": s.headers.get("content-length")})
            b = flow.metadata.get("ytbytes")
            if b:
                d.update({"resp_len": b[0], "t_first_byte": b[1], "t_last_byte": b[2]})
                if "googlevideo.com" in r.pretty_host:
                    base = os.path.join(ctx.options.ytout, "bodies", f"{self.n:05d}")
                    with gzip.open(base + ".head.gz", "wb") as g:
                        g.write(bytes(b[3]))
                    if r.raw_content:
                        with gzip.open(base + ".req.gz", "wb") as g:
                            g.write(r.raw_content)
                    d["body"] = os.path.basename(base)
            else:
                d["resp_len"] = len(s.raw_content or b"")
        if err:
            d["err"] = err
        if r.pretty_host in KEEP_BODY or "/youtubei/" in u.path or "/api/stats" in u.path or "/pagead" in u.path:
            base = os.path.join(ctx.options.ytout, "bodies", f"{self.n:05d}")
            try:
                if r.raw_content:
                    with gzip.open(base + ".req.gz", "wb") as g:
                        g.write(r.get_content(strict=False) or r.raw_content)
                if s is not None and s.raw_content and not flow.metadata.get("ytbytes"):
                    with gzip.open(base + ".resp.gz", "wb") as g:
                        g.write(s.get_content(strict=False) or s.raw_content)
                d["body"] = os.path.basename(base)
            except Exception as e:  # noqa
                d["body_err"] = str(e)
        self.w(self.f, d)


addons = [Yt()]
