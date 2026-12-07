"""mitmproxy addon for ytmitm.yml: logs every client TLS handshake (accepted or rejected by the app) and every decrypted
request as JSON lines, tagged with the scenario named in $YTMITM_SCENARIO_FILE. Saves YouTube /youtubei/v1/player
request and response bodies (the first few per scenario) next to the log."""
import json
import os
import time

OUT = os.environ.get("YTMITM_OUT", ".")
SCEN = os.environ.get("YTMITM_SCENARIO_FILE", "")
os.makedirs(os.path.join(OUT, "bodies"), exist_ok=True)
_saved = {}


def _scen():
    try:
        with open(SCEN) as f:
            return f.read().strip()
    except OSError:
        return "?"


def _w(d):
    d["t"] = round(time.time(), 3)
    d["scen"] = _scen()
    with open(os.path.join(OUT, "mitm.jsonl"), "a") as f:
        f.write(json.dumps(d) + "\n")


def tls_established_client(data):
    _w({"ev": "tls_ok", "sni": data.conn.sni, "alpn": (data.conn.alpn or b"").decode(errors="replace")})


def tls_failed_client(data):
    _w({"ev": "tls_fail", "sni": data.conn.sni, "err": str(data.conn.error)})


def response(flow):
    r = flow.request
    d = {"ev": "http", "host": r.pretty_host, "path": r.path[:200], "method": r.method,
         "status": flow.response.status_code, "req_ct": r.headers.get("content-type", ""),
         "resp_ct": flow.response.headers.get("content-type", ""), "resp_len": len(flow.response.raw_content or b""),
         "ua": r.headers.get("user-agent", "")[:160]}
    _w(d)
    if "/youtubei/v1/player" in r.path or "/youtubei/v1/next" in r.path:
        sc = _scen()
        k = (sc, r.path.split("?")[0])
        n = _saved.get(k, 0)
        if n < 3:
            _saved[k] = n + 1
            base = os.path.join(OUT, "bodies", f"{sc}-{r.path.split('?')[0].rsplit('/', 1)[-1]}-{n}")
            with open(base + ".req", "wb") as f:
                f.write(r.raw_content or b"")
            with open(base + ".resp", "wb") as f:
                f.write(flow.response.content or b"")
            with open(base + ".hdr.json", "w") as f:
                json.dump({"req": dict(r.headers), "resp": dict(flow.response.headers), "url": r.url[:500]}, f, indent=1)


def error(flow):
    _w({"ev": "flow_error", "host": flow.request.pretty_host if flow.request else "", "err": str(flow.error)})
