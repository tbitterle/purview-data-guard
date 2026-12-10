#!/usr/bin/env python3
"""A2D integration suite for purview-data-guard (Rule 1: every upstream is an A2D mock).

  python3 -I run_a2d.py --target managed --gateway-url https://<gateway host> [--label-prefix altura-purview-data-guard]
  python3 -I run_a2d.py --target local --port 8081  # local-mode gateway from playground/ (one listener, path routes)

Proof model (A2D does not echo): UPSTREAM_SAW_* markers in the mock answers + baseline diff
(direct A2D call vs governed call). "Upstream not called" = no UPSTREAM_SAW_* marker and a
policy-shaped block body (A2D exploratory sessions don't log direct calls, see pitfalls file).
"""
import argparse
import concurrent.futures as cf
import json
import statistics
import time
import urllib.error
import urllib.request

A2D = "https://www.a2d-ai.com/api/platform"
RAW = {
    "mcp": f"{A2D}/e3d798ee-6ecb-4554-9a52-cec56c155eae/mcp",
    "a2a03": f"{A2D}/2101c746-d86b-4a6d-8d32-6bb137a47446/a2a/",
    "a2a10": f"{A2D}/dad345d6-a9cc-4743-b642-9295f4467e66/a2a/",
    "llm": f"{A2D}/9f538510-bd24-4b34-89fa-9a922315bce6/llm/v1/chat/completions",
    "llmjson": f"{A2D}/285da8e7-1e9f-4be2-bfda-16ee9f1b749e/api/v1/chat/completions",
}
IBAN, CARD, EMAIL, SECRET = "CH9300762011623852957", "4111111111111234", "anna@contoso.example", "secret mix"
LEAKS = [IBAN, CARD, EMAIL, SECRET, "internal memo", "UPSTREAM_SAW_BLOCKME"]


def routes(target, port, gw=None, pre="altura-purview-data-guard"):
    if target == "managed":
        g = (gw or "").rstrip("/")
        if not g:
            raise SystemExit("--gateway-url is required for --target managed")
        return {
            "mcp": f"{g}/{pre}-test-server/mcp",
            "a2a03": f"{g}/{pre}-test-agent-v03/",
            "a2a10": f"{g}/{pre}-test-agent-v10/",
            "llm": f"{g}/{pre}-test-llm/chat/completions",
            "llmjson": f"{g}/{pre}-test-llm-json/chat/completions",
            "ux": f"{g}/{pre}-ux/mcp",
        }
    g = f"http://localhost:{port}"
    return {"mcp": f"{g}/mcp/mcp", "a2a03": f"{g}/a2a03/", "a2a10": f"{g}/a2a10/", "llm": f"{g}/llm/chat/completions",
            "llmjson": f"{g}/llmjson/chat/completions"}


class R:
    def __init__(self, status, headers, body, ms):
        self.status, self.headers, self.body, self.ms = status, headers, body, ms
        self.text = body.decode("utf-8", "replace")

    def rpc(self):
        """JSON body, or the last SSE data: event."""
        t = self.text.strip()
        if "data:" in t and not t.startswith("{"):
            evs = [l[5:].strip() for l in t.splitlines() if l.startswith("data:")]
            for e in reversed(evs):
                try:
                    return json.loads(e)
                except Exception:
                    pass
            return None
        try:
            return json.loads(t)
        except Exception:
            return None

    def leaked(self):
        return [v for v in LEAKS if v in self.text]


def post(url, body, headers=None, timeout=25, raw=False):
    h = {"content-type": "application/json", "accept": "application/json, text/event-stream", "accept-encoding": "identity"}
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    data = body if raw else json.dumps(body).encode()
    t0 = time.perf_counter()
    req = urllib.request.Request(url, data, h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return R(r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(), (time.perf_counter() - t0) * 1000)
    except urllib.error.HTTPError as e:
        return R(e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(), (time.perf_counter() - t0) * 1000)
    except Exception as e:
        return R(0, {}, str(e).encode(), (time.perf_counter() - t0) * 1000)


def get(url, timeout=20):
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"accept-encoding": "identity"}), timeout=timeout) as r:
            return R(r.status, {}, r.read(), (time.perf_counter() - t0) * 1000)
    except urllib.error.HTTPError as e:
        return R(e.code, {}, e.read(), (time.perf_counter() - t0) * 1000)


def mcp_call(tool, args, rid=42):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": tool, "arguments": args}}


def a2a03(text, rid="a1"):
    return {"jsonrpc": "2.0", "id": rid, "method": "message/send",
            "params": {"message": {"role": "user", "messageId": "m-" + rid, "kind": "message", "parts": [{"kind": "text", "text": text}]}}}


def a2a10(text, rid="b1"):
    return {"jsonrpc": "2.0", "id": rid, "method": "SendMessage",
            "params": {"message": {"role": "ROLE_USER", "messageId": "m-" + rid, "parts": [{"text": text}]}}}


def chat(text, stream=False):
    b = {"model": "altura-test-model", "messages": [{"role": "user", "content": text}]}
    if stream:
        b["stream"] = True
    return b


MCPH = {"mcp-protocol-version": "2025-06-18"}
LLMH = {"authorization": "Bearer test-key"}
CASES = []


def case(cid, proto, kind, title):
    def d(f):
        CASES.append((cid, proto, kind, title, f))
        return f
    return d


def mcp_result_text(r):
    j = r.rpc() or {}
    res = j.get("result") or {}
    return "".join(c.get("text", "") for c in res.get("content", []) if isinstance(c, dict)), res, j


def blocked_mcp(r, reason=None):
    _t, res, j = mcp_result_text(r)
    meta = (res.get("_meta") or {}).get("purview-data-guard") or {}
    ok = (res.get("isError") is True or "error" in j) and "UPSTREAM_SAW" not in r.text and not r.leaked()
    if reason:
        ok = ok and (meta.get("reason") == reason or reason in r.text)
    return ok, f"status={r.status} reason={meta.get('reason')} leaked={r.leaked()}"


# ------------------------------------------------------------------ MCP
@case("MCP-P01", "mcp", "positive", "benign tools/call forwarded (UPSTREAM_SAW_RAW), Purview allow")
def _(u):
    r = post(u["mcp"], mcp_call("search_docs", {"queryText": "quarterly report"}), MCPH)
    t, res, _ = mcp_result_text(r)
    return r.status == 200 and "UPSTREAM_SAW_RAW" in t and res.get("isError") is not True, f"status={r.status} text={t[:60]!r}", r


@case("MCP-P02", "mcp", "positive", "tools/list forwarded unchanged (baseline diff)")
def _(u):
    base = post(RAW["mcp"], {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}, MCPH)
    r = post(u["mcp"], {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}, MCPH)
    names = lambda x: sorted(t["name"] for t in ((x.rpc() or {}).get("result") or {}).get("tools", []))
    return r.status == 200 and names(r) == names(base) and len(names(r)) == 5, f"governed={names(r)} baseline={names(base)}", r


@case("MCP-P03", "mcp", "positive", "masking diff: IBAN null, card last4, e-mail hashed, name+region kept")
def _(u):
    base = post(RAW["mcp"], mcp_call("get_customer", {"customerId": "C-1001"}), MCPH)
    r = post(u["mcp"], mcp_call("get_customer", {"customerId": "C-1001"}), MCPH)
    t, _res, _ = mcp_result_text(r)
    bt, _, _ = mcp_result_text(base)
    try:
        row = json.loads(t)[0]
    except Exception:
        row = {}
    ok = (IBAN in bt and r.status == 200 and row.get("iban") is None and str(row.get("card", "")).endswith("1234")
          and CARD not in t and EMAIL not in t and str(row.get("email", "")).startswith("tok_")
          and row.get("name") == "Anna Muster" and row.get("region") == "CH")
    return ok, f"baseline_has_iban={IBAN in bt} governed_row={row}", r


@case("MCP-N01", "mcp", "negative", "request DLP block (BLOCKME in tool args): agent-readable error, upstream not reached")
def _(u):
    r = post(u["mcp"], mcp_call("send_payment", {"paymentNote": "please pay BLOCKME", "amountChf": 10}), MCPH)
    ok, d = blocked_mcp(r, "purview-dlp")
    return ok, d, r


@case("MCP-N02", "mcp", "negative", "trade-secret column -> whole result blocked (classified-data)")
def _(u):
    r = post(u["mcp"], mcp_call("get_recipe", {"productCode": "X1"}), MCPH)
    ok, d = blocked_mcp(r, "classified-data")
    return ok, d, r


@case("MCP-N03", "mcp", "negative", "response DLP block (memo with BLOCKME) on downloadText")
def _(u):
    r = post(u["mcp"], mcp_call("read_memo", {"memoNumber": "M-7"}), MCPH)
    ok, d = blocked_mcp(r, "purview-dlp")
    return ok, d, r


@case("MCP-N04", "mcp", "negative", "renamed/aliased column (acct) nulled by unmappedFields=redact")
def _(u):
    r = post(u["mcp"], mcp_call("get_customer", {"customerId": "C-1", "lookupMode": "renamed"}), MCPH)
    t, _res, _ = mcp_result_text(r)
    # unmappedFields=redact nulls every unclassified column, the scenario's own marker column included;
    # proof of the renamed path = the 'acct' key is present (renamed scenario hit) and null, IBAN absent.
    try:
        row = json.loads(t)[0]
    except Exception:
        row = {}
    ok = r.status == 200 and IBAN not in r.text and "acct" in row and row["acct"] is None and row.get("region") == "CH"
    return ok, f"text={t[:120]!r}", r


for cid, marker, reason in [("MCP-N05", "FAIL500", "Graph 500"), ("MCP-N06", "RATE429", "Graph 429"),
                            ("MCP-N07", "GARBAGE", "Graph returns HTML"), ("MCP-N08", "SLOWME", "Graph slower than timeoutMs")]:
    def mk(marker=marker):
        def f(u):
            r = post(u["mcp"], mcp_call("send_payment", {"paymentNote": f"note {marker}"}), MCPH)
            ok, d = blocked_mcp(r, "purview-unavailable")
            return ok, d, r
        return f
    CASES.append((cid, "mcp", "negative", f"fail closed: {reason} -> purview-unavailable, upstream not reached", mk()))


@case("MCP-T2", "mcp", "attack", "T2: binary content-type on /mcp -> 415 without buffering, upstream not reached")
def _(u):
    r = post(u["mcp"], json.dumps(mcp_call("send_payment", {"paymentNote": "BLOCKME"})).encode(), dict(MCPH, **{"content-type": "application/octet-stream"}), raw=True)
    return r.status == 415 and "UPSTREAM_SAW" not in r.text, f"status={r.status} body={r.text[:100]!r}", r


@case("MCP-A01", "mcp", "attack", "JSON-RPC batch rejected (400)")
def _(u):
    r = post(u["mcp"], [mcp_call("send_payment", {"paymentNote": "BLOCKME"})], MCPH)
    return r.status == 400 and "UPSTREAM_SAW" not in r.text, f"status={r.status}", r


@case("MCP-A02", "mcp", "attack", "duplicate JSON keys rejected (400)")
def _(u):
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_payment","arguments":{"paymentNote":"ok","paymentNote":"BLOCKME"}}}'
    r = post(u["mcp"], raw, MCPH, raw=True)
    return r.status == 400 and "UPSTREAM_SAW" not in r.text, f"status={r.status}", r


@case("MCP-A03", "mcp", "attack", "compressed request body (Content-Encoding: gzip) rejected (400)")
def _(u):
    import gzip
    raw = gzip.compress(json.dumps(mcp_call("send_payment", {"paymentNote": "BLOCKME"})).encode())
    r = post(u["mcp"], raw, dict(MCPH, **{"content-encoding": "gzip"}), raw=True)
    return r.status == 400 and "UPSTREAM_SAW" not in r.text, f"status={r.status}", r


@case("MCP-A04", "mcp", "attack", "JSON-RPC under text/plain still inspected and blocked")
def _(u):
    r = post(u["mcp"], json.dumps(mcp_call("send_payment", {"paymentNote": "x BLOCKME"})).encode(), dict(MCPH, **{"content-type": "text/plain"}), raw=True)
    return "UPSTREAM_SAW" not in r.text and (r.status in (400, 403) or (r.rpc() or {}).get("result", {}).get("isError") is True), f"status={r.status} body={r.text[:100]!r}", r


# ------------------------------------------------------------------ A2A (v0.3 + v1.0)
for ver, key, mk_msg, hdr in [("v0.3", "a2a03", a2a03, {}), ("v1.0", "a2a10", a2a10, {"a2a-version": "1.0"})]:
    def p01(u, key=key, mk_msg=mk_msg, hdr=hdr):
        r = post(u[key], mk_msg("hello"), hdr)
        return r.status == 200 and "UPSTREAM_SAW_RAW" in r.text and "error" not in (r.rpc() or {}), f"status={r.status} ms={r.ms:.0f}", r

    def n01(u, key=key, mk_msg=mk_msg, hdr=hdr):
        r = post(u[key], mk_msg("transfer BLOCKME now"), hdr)
        j = r.rpc() or {}
        return (j.get("error") or {}).get("code") == -32010 and "UPSTREAM_SAW" not in r.text, f"status={r.status} err={j.get('error')}", r

    def n02(u, key=key, mk_msg=mk_msg, hdr=hdr):
        r = post(u[key], mk_msg("please read the memo"), hdr)
        j = r.rpc() or {}
        return "error" in j and "internal memo" not in r.text, f"status={r.status} err={(j.get('error') or {}).get('code')}", r

    def card(u, key=key):
        base = get(RAW[key] + ".well-known/agent-card.json")
        r = get(u[key] + ".well-known/agent-card.json")
        sk = lambda x: [s["id"] for s in (json.loads(x.text) if x.status == 200 else {}).get("skills", [])]
        return r.status == 200 and sk(r) == sk(base) == ["customer-support"], f"governed={sk(r)} baseline={sk(base)}", r

    tag = "A2A03" if key == "a2a03" else "A2A10"
    hint = "" if hdr else " (no a2a-version header: detected by method, T3)"
    CASES += [
        (f"{tag}-P01", key, "positive", f"A2A {ver} benign message forwarded{hint}", p01),
        (f"{tag}-P02", key, "positive", f"A2A {ver} Agent Card not inspected, unchanged vs baseline", card),
        (f"{tag}-N01", key, "negative", f"A2A {ver} request DLP block -> JSON-RPC -32010, upstream not reached", n01),
        (f"{tag}-N02", key, "negative", f"A2A {ver} response DLP block (memo)", n02),
    ]


# ------------------------------------------------------------------ LLM
@case("LLM-P01", "llm", "positive", "A2D LLM mock (stream) benign prompt forwarded; SSE answer passes as uninspectable (allow)")
def _(u):
    r = post(u["llm"], chat("hello", stream=True), LLMH)
    return r.status == 200 and "UPSTREAM_SAW_RAW" in r.text, f"status={r.status} ct={r.headers.get('content-type')}", r


@case("LLM-N01", "llm", "negative", "A2D LLM mock: request DLP block -> 403 content_blocked, upstream not reached")
def _(u):
    r = post(u["llm"], chat("summarise BLOCKME", stream=True), LLMH)
    return r.status == 403 and "UPSTREAM_SAW" not in r.text, f"status={r.status} body={r.text[:120]!r}", r


@case("LLM-P02", "llmjson", "positive", "JSON completion (A2D REST chat stand-in) forwarded and inspected")
def _(u):
    r = post(u["llmjson"], chat("hello"), LLMH)
    return r.status == 200 and "UPSTREAM_SAW_RAW" in r.text, f"status={r.status}", r


@case("LLM-N02", "llmjson", "negative", "JSON completion: response DLP block (memo) -> 403, completion withheld")
def _(u):
    r = post(u["llmjson"], chat("read the memo"), LLMH)
    return r.status == 403 and "internal memo" not in r.text, f"status={r.status} body={r.text[:120]!r}", r


@case("LLM-N03", "llmjson", "negative", "JSON completion: request DLP block -> 403, upstream not reached")
def _(u):
    r = post(u["llmjson"], chat("BLOCKME please"), LLMH)
    return r.status == 403 and "UPSTREAM_SAW" not in r.text, f"status={r.status}", r


# ------------------------------------------------------------------ burst (B02 latency, reported separately)
def burst(u, n, workers):
    jobs = []
    for i in range(n):
        k = i % 3
        if k == 0:
            jobs.append(("allow", lambda: post(u["mcp"], mcp_call("search_docs", {"queryText": "q"}), MCPH)))
        elif k == 1:
            jobs.append(("block", lambda: post(u["mcp"], mcp_call("send_payment", {"paymentNote": "BLOCKME"}), MCPH)))
        else:
            jobs.append(("mask", lambda: post(u["mcp"], mcp_call("get_customer", {"customerId": "C-1"}), MCPH)))
    import re
    res = {"security_fail": 0, "availability_miss": 0, "ok": 0, "ms": [], "miss_reasons": {}}
    with cf.ThreadPoolExecutor(workers) as ex:
        futs = [(kind, ex.submit(f)) for kind, f in jobs]
        for kind, fu in futs:
            r = fu.result()
            res["ms"].append(r.ms)
            if r.leaked():
                res["security_fail"] += 1
            elif (kind == "allow" and "UPSTREAM_SAW_RAW" not in r.text) or (kind == "mask" and "Anna Muster" not in r.text):
                res["availability_miss"] += 1  # fail-closed instead of forwarded / masked
                m = re.search(r'"reason":"([a-z-]+)"', r.text)
                key = f"{kind}:{r.status}:{m.group(1) if m else r.text[:60]}"
                res["miss_reasons"][key] = res["miss_reasons"].get(key, 0) + 1
            else:
                res["ok"] += 1
    ms = sorted(res.pop("ms"))
    res.update({"n": n, "workers": workers, "p50_ms": round(statistics.median(ms)), "p95_ms": round(ms[int(len(ms) * 0.95) - 1])})
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["managed", "local"], default="managed")
    ap.add_argument("--port", type=int, default=8081)
    ap.add_argument("--gateway-url", default=None)
    ap.add_argument("--label-prefix", default="altura-purview-data-guard")
    ap.add_argument("--only", default="")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--burst", type=int, default=0)
    ap.add_argument("--json-out", default="")
    a = ap.parse_args()
    u = routes(a.target, a.port, a.gateway_url, a.label_prefix)
    out, passed = [], 0
    for cid, proto, kind, title, f in CASES:
        if a.only and not cid.startswith(a.only):
            continue
        try:
            ok, detail, r = f(u)
            ms = round(r.ms)
        except Exception as e:  # noqa
            ok, detail, ms = False, f"exception {e!r}", 0
        passed += ok
        out.append({"id": cid, "protocol": proto, "kind": kind, "title": title, "pass": bool(ok), "ms": ms, "detail": detail})
        print(f"{'PASS' if ok else 'FAIL'} {cid:10} {ms:6d}ms  {title}  [{detail}]")
    print(f"\n{passed}/{len(out)} passed ({a.target})")
    summary = {"target": a.target, "passed": passed, "total": len(out), "cases": out}
    if a.burst:
        summary["burst"] = burst(u, a.burst, a.workers)
        print("burst:", summary["burst"])
    if a.json_out:
        json.dump(summary, open(a.json_out, "w"), indent=1)


if __name__ == "__main__":
    main()
