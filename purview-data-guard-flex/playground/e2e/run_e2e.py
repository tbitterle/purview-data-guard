#!/usr/bin/env python3
# Copyright 2026 The purview-data-guard authors. Licensed under Apache-2.0.
"""End-to-end, negative and attack suite for purview-data-guard on a real Omni Gateway.

Stdlib only. Works against the local Docker playground and a managed Omni Gateway.

  python3 -I e2e/run_e2e.py --target local                   # playground (8081 + 8082 + mock admin 9080)
  python3 -I e2e/run_e2e.py --target managed --base URL [--header 'client_id: x'] [--base-raw URL]

Each case has tags; a case runs only when the target provides all of them:
  admin     mock admin API (/__stats, /__scenario) to prove the upstream was / was not called
  local     upstream modes only the local mock implements (gzip, chunked, content-type lies, LLM, A2A)
  jwt       a second instance behind JWT Validation (end-user oid from a signed token)
  mcpmock   an upstream that returns MCP results (local mock or A2D); absent with an echo upstream
  echo      an echo upstream (httpbin /anything): sensitive values come back inside the echo
"""
import argparse
import base64
import concurrent.futures as cf
import gzip
import hashlib
import hmac
import http.client
import json
import random
import statistics
import string
import sys
import time
import urllib.parse

IBAN = "CH9300762011623852957"
CARD = "4111111111111234"
EMAIL = "anna@contoso.example"
SECRET = "secret mix"
LEAKS = [IBAN, CARD, EMAIL, SECRET]
HMAC_KEY = b"local-playground-hmac-key-32-bytes!!"
USER_OID = "12345678-aaaa-4bbb-8ccc-1234567890ab"


# ---------------------------------------------------------------- HTTP helpers
class Resp:
    def __init__(self, status, headers, body, ms):
        self.status, self.headers, self.body, self.ms = status, headers, body, ms

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    def json(self):
        try:
            v = json.loads(self.body)
            return v if isinstance(v, dict) else None   # only objects are protocol replies
        except Exception:
            return None

    def leaked(self):
        return [v for v in LEAKS if v in self.text]


def req(url, body=b"", headers=None, method="POST", timeout=20):
    u = urllib.parse.urlsplit(url)
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(u.hostname, u.port, timeout=timeout)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    h = {"content-type": "application/json"}
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    t0 = time.perf_counter()
    try:
        conn.request(method, path, body=body if isinstance(body, (bytes, bytearray)) else body.encode(), headers=h)
        r = conn.getresponse()
        data = r.read()
        return Resp(r.status, {k.lower(): v for k, v in r.getheaders()}, data, (time.perf_counter() - t0) * 1000)
    except Exception as e:  # network-level failure is a result too
        return Resp(0, {}, str(e).encode(), (time.perf_counter() - t0) * 1000)
    finally:
        conn.close()


def rpc(method, params=None, rid=1):
    m = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        m["params"] = params
    return json.dumps(m)


def tool(name, args, rid=1):
    return rpc("tools/call", {"name": name, "arguments": args}, rid)


WORKERS = {"n": 40}


def jwt(claims, key=None):
    key = key or HMAC_KEY
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    pay = b64(json.dumps(claims).encode())
    sig = b64(hmac.new(key, head + b"." + pay, hashlib.sha256).digest())
    return (head + b"." + pay + b"." + sig).decode()


def unsigned_jwt(claims):
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    return f"{b64(json.dumps({'alg': 'none'}).encode())}.{b64(json.dumps(claims).encode())}."


# ---------------------------------------------------------------- target
class Target:
    def __init__(self, a):
        self.name = a.target
        self.tags = set()
        self.hdr = {}
        for h in a.header or []:
            k, v = h.split(":", 1)
            self.hdr[k.strip()] = v.strip()
        if a.target == "local":
            self.base = a.base or "http://localhost:8081/mcp"
            self.jwt_base = a.jwt_base or "http://localhost:8082/mcp"
            self.admin = a.admin or "http://localhost:9080"
            self.tags |= {"admin", "local", "jwt", "mcpmock"}
        else:
            self.base = a.base
            self.jwt_base = a.jwt_base
            self.admin = a.admin
            if self.admin:
                self.tags.add("admin")
            if self.jwt_base:
                self.tags.add("jwt")
            self.tags.add(a.upstream_kind)
            if a.a2d:
                self.tags.add("a2d")
        self.root = self.base.rsplit("/", 1)[0]

    def post(self, body, headers=None, url=None, **kw):
        h = dict(self.hdr)
        h.update(headers or {})
        return req(url or self.base, body, h, **kw)

    def stats(self):
        return json.loads(req(self.admin + "/__stats", method="GET").body)

    def reset(self, **scen):
        req(self.admin + "/__reset")
        if scen:
            req(self.admin + "/__scenario", json.dumps(scen))


# ---------------------------------------------------------------- cases
CASES = []


def case(cid, cat, title, tags=()):
    def deco(fn):
        CASES.append((cid, cat, title, set(tags), fn))
        return fn
    return deco


def _obj(v):
    return v if isinstance(v, dict) else {}


def blocked_mcp(r):
    j = r.json() or {}
    return (_obj(j.get("result")).get("isError") is True) or ("error" in j)


def reason(r):
    j = r.json() or {}
    meta = _obj(_obj(j.get("result")).get("_meta")).get("purview-data-guard")
    err = j.get("error")
    return _obj(meta).get("reason") or _obj(_obj(err).get("data")).get("reason") or j.get("reason") \
        or (err if isinstance(err, str) else "") or _obj(err).get("code") or ""


# ---- positive
@case("P01", "positive", "Benign tool call passes and is evaluated by Purview")
def p01(t):
    r = t.post(tool("search_docs", {"q": "quarterly report"}))
    ok = r.status == 200 and not blocked_mcp(r)
    return ok, f"HTTP {r.status}, isError={(r.json() or {}).get('result', {}).get('isError')}, {r.ms:.0f} ms"


@case("P02", "positive", "Classified columns masked (IBAN null, card last4, e-mail keyed hash)", tags=("mcpmock",))
def p02(t):
    r = t.post(tool("get_customer", {"id": "1"}))
    j = r.json() or {}
    rows = ((j.get("result") or {}).get("structuredContent") or {}).get("rows") or [{}]
    row = rows[0]
    ok = r.status == 200 and not r.leaked() and row.get("iban") is None and row.get("card") == "****1234" \
        and str(row.get("email", "")).startswith("tok_") and row.get("name") == "Anna Muster"
    return ok, f"HTTP {r.status}, row={row}, leaks={r.leaked()}"


@case("P03", "positive", "Classified values masked inside an echo upstream", tags=("echo",))
def p03(t):
    r = t.post(tool("get_customer", {"iban": IBAN, "email": EMAIL, "card": CARD, "note": "hello"}))
    return r.status == 200 and not r.leaked(), f"HTTP {r.status}, leaks={r.leaked()}"


@case("P04", "positive", "Non-governed method (tools/list) passes untouched", tags=("mcpmock",))
def p04(t):
    r = t.post(rpc("tools/list", {}))
    return r.status == 200 and "result" in (r.json() or {}), f"HTTP {r.status}"


@case("P05", "positive", "LLM chat (OpenAI-compatible) benign prompt passes", tags=("local",))
def p05(t):
    r = t.post(json.dumps({"model": "m", "messages": [{"role": "user", "content": "summarise the meeting"}]}), url=t.root + "/v1/chat/completions")
    return r.status == 200 and "echo:" in r.text, f"HTTP {r.status}"


@case("P06", "positive", "A2A message/send benign passes", tags=("local",))
def p06(t):
    body = rpc("message/send", {"message": {"role": "user", "messageId": "m1", "parts": [{"kind": "text", "text": "status of order 42"}]}})
    r = t.post(body, {"a2a-version": "0.3"}, url=t.root + "/a2a")
    return r.status == 200 and not blocked_mcp(r), f"HTTP {r.status}"


@case("P07", "positive", "JWT instance: end-user oid from the signed token reaches Purview", tags=("jwt", "admin"))
def p07(t):
    t.reset()
    r = t.post(tool("search_docs", {"q": "hi"}), {"authorization": "Bearer " + jwt({"oid": USER_OID, "sub": "u1"})}, url=t.jwt_base)
    users = t.stats()["process_users"]
    return r.status == 200 and users and all(u == USER_OID for u in users), f"HTTP {r.status}, purview users={set(users)}"


@case("P08", "positive", "No protection scope: forwarded, processContent skipped, metadata-only audit", tags=("admin", "jwt"))
def p08(t):
    t.reset(noScope=True)
    fresh = "%08x-0000-4000-8000-000000000008" % random.getrandbits(32)  # new user -> no cached scope
    r = t.post(tool("search_docs", {"q": "anything BLOCKME"}), {"authorization": "Bearer " + jwt({"oid": fresh})}, url=t.jwt_base)
    s = t.stats()
    t.reset()
    ok = r.status == 200 and not blocked_mcp(r) and s["process"] == 0 and s.get("activities", 0) >= 1
    return ok, f"HTTP {r.status}, processContent={s['process']}, contentActivities={s.get('activities', 0)}"


@case("P09", "positive", "Caches: 20 calls cost 1 token + 1 scope compute", tags=("admin",))
def p09(t):
    t.reset()
    for i in range(20):
        t.post(tool("search_docs", {"q": f"cache {i}"}))
    s = t.stats()
    # the gateway may run several workers, each with its own cache
    return s["token"] <= 4 and s["scopes"] <= 4, f"token={s['token']}, scopes={s['scopes']}, process={s['process']}"


@case("P10", "positive", "Graph v1.0 contract on the wire: strict stand-in accepts every call; ETag + Prefer sent", tags=("admin", "jwt"))
def p10(t):
    t.reset()
    t.post(tool("search_docs", {"q": "contract check"}))
    s1 = t.stats()
    t.reset(noScope=True)
    fresh = "%08x-0000-4000-8000-000000000010" % random.getrandbits(32)
    t.post(tool("search_docs", {"q": "contract audit"}), {"authorization": "Bearer " + jwt({"oid": fresh})}, url=t.jwt_base)
    s2 = t.stats()
    t.reset()
    hdrs = s1.get("process_headers") or []
    ok = s1.get("contract_errors", 0) == 0 and s2.get("contract_errors", 0) == 0 and hdrs \
        and all(h.get("if-none-match") == "scope-1" and h.get("prefer") == "evaluateInline" for h in hdrs) \
        and s2.get("activities", 0) >= 1
    return ok, f"contract errors={s1.get('contract_errors', 0)}+{s2.get('contract_errors', 0)}, processContent headers={hdrs[:1]}, contentActivities accepted={s2.get('activities', 0)}"


# ---- negative
@case("N01", "negative", "Purview DLP blocks tool arguments; no echo; upstream not called", tags=("admin",))
def n01(t):
    t.reset()
    r = t.post(tool("send_payment", {"iban": IBAN, "memo": "BLOCKME"}))
    s = t.stats()
    ok = r.status == 200 and blocked_mcp(r) and IBAN not in r.text and s["upstream"] == 0
    return ok, f"HTTP {r.status}, reason={reason(r)}, upstream calls={s['upstream']}"


@case("N01m", "negative", "Purview DLP blocks tool arguments; no echo (no admin)", tags=())
def n01m(t):
    r = t.post(tool("send_payment", {"iban": IBAN, "memo": "BLOCKME"}))
    return blocked_mcp(r) and IBAN not in r.text, f"HTTP {r.status}, reason={reason(r)}"


@case("N02", "negative", "LLM prompt blocked with 403 content_blocked", tags=("local",))
def n02(t):
    r = t.post(json.dumps({"model": "m", "messages": [{"role": "user", "content": "send BLOCKME"}]}), url=t.root + "/v1/chat/completions")
    return r.status == 403 and "BLOCKME" not in r.text, f"HTTP {r.status}, body={r.text[:120]}"


@case("N03", "negative", "A2A message blocked", tags=("local",))
def n03(t):
    body = rpc("message/send", {"message": {"role": "user", "messageId": "m1", "parts": [{"kind": "text", "text": "BLOCKME"}]}})
    r = t.post(body, {"a2a-version": "0.3"}, url=t.root + "/a2a")
    return "BLOCKME" not in r.text and (r.status >= 400 or "error" in (r.json() or {})), f"HTTP {r.status}, body={r.text[:120]}"


@case("N04", "negative", "Column classified as trade secret -> whole result blocked", tags=("mcpmock",))
def n04(t):
    r = t.post(tool("get_recipe", {"product": "X1"}))
    return blocked_mcp(r) and SECRET not in r.text, f"HTTP {r.status}, reason={reason(r)}"


@case("N05", "negative", "Purview slow (3 s > 1.5 s timeout) -> fail closed fast")
def n05(t):
    r = t.post(tool("search_docs", {"q": "SLOWME"}))
    return blocked_mcp(r) and r.ms < 2900, f"HTTP {r.status}, reason={reason(r)}, {r.ms:.0f} ms"


@case("N06", "negative", "Purview HTTP 500 -> fail closed")
def n06(t):
    r = t.post(tool("search_docs", {"q": "FAIL500"}))
    return blocked_mcp(r), f"reason={reason(r)}"


@case("N07", "negative", "Purview HTTP 429 -> fail closed")
def n07(t):
    r = t.post(tool("search_docs", {"q": "RATE429"}))
    return blocked_mcp(r), f"reason={reason(r)}"


@case("N08", "negative", "Purview returns HTML -> fail closed")
def n08(t):
    r = t.post(tool("search_docs", {"q": "GARBAGE"}))
    return blocked_mcp(r), f"reason={reason(r)}"


@case("N09", "negative", "JWT instance: no token -> rejected by JWT Validation (400/401), upstream not called", tags=("jwt",))
def n09(t):
    r = t.post(tool("search_docs", {"q": "x"}), url=t.jwt_base)
    return r.status in (400, 401), f"HTTP {r.status}"


@case("N10", "negative", "JWT instance: wrong signing key -> 401", tags=("jwt",))
def n10(t):
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + jwt({"oid": USER_OID}, b"attacker-key-attacker-key-attacker!")}, url=t.jwt_base)
    return r.status == 401, f"HTTP {r.status}"


@case("N11", "negative", "JWT instance: alg=none token -> 401", tags=("jwt",))
def n11(t):
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + unsigned_jwt({"oid": USER_OID})}, url=t.jwt_base)
    return r.status == 401, f"HTTP {r.status}"


@case("N12", "negative", "JWT instance: oid with path traversal -> identity-required, Graph path never built", tags=("jwt", "admin"))
def n12(t):
    t.reset()
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + jwt({"oid": "../../../me/x"})}, url=t.jwt_base)
    s = t.stats()
    return blocked_mcp(r) and s["scopes"] == 0 and s["upstream"] == 0, f"reason={reason(r)}, scopes={s['scopes']}"


@case("N13", "negative", "JWT instance: valid token without oid -> identity-required", tags=("jwt",))
def n13(t):
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + jwt({"sub": "u1"})}, url=t.jwt_base)
    return blocked_mcp(r) and "identity" in reason(r), f"reason={reason(r)}"


@case("N14", "negative", "Response-side DLP: tool output trips Purview -> blocked", tags=("mcpmock",))
def n14(t):
    r = t.post(tool("leak_tool", {}))
    return blocked_mcp(r) and "BLOCKME" not in r.text, f"HTTP {r.status}, reason={reason(r)}"


@case("N15", "negative", "Graph protectionScopes 503 for a new user -> fail closed, upstream not called", tags=("admin", "jwt"))
def n15(t):
    t.reset(scopesStatus=503)
    fresh = "%08x-0000-4000-8000-000000000015" % random.getrandbits(32)
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + jwt({"oid": fresh})}, url=t.jwt_base)
    s = t.stats()
    t.reset()
    return blocked_mcp(r) and s["upstream"] == 0, f"reason={reason(r)}, upstream calls={s['upstream']}"


@case("N16", "negative", "Data Map 503 on a masked tool -> fail closed, nothing unmasked", tags=("admin", "mcpmock"))
def n16(t):
    t.reset(atlasStatus=503)
    r = t.post(tool("get_customer", {"id": "2"}))
    t.reset()
    return not r.leaked(), f"HTTP {r.status}, reason={reason(r) or 'cached classifications used'}, leaks={r.leaked()}"


# ---- attacks / bypass
@case("A01", "attack", "Accept-Encoding: gzip to get an uninspectable response", tags=("mcpmock",))
def a01(t):
    r = t.post(tool("get_customer", {"id": "1"}), {"accept-encoding": "gzip"})
    body = r.body
    if r.headers.get("content-encoding") == "gzip":
        body = gzip.decompress(body)
    return all(v.encode() not in body for v in LEAKS), f"HTTP {r.status}, ce={r.headers.get('content-encoding')}"


@case("A02", "attack", "Accept: text/event-stream to get an SSE response for a masked tool", tags=("mcpmock",))
def a02(t):
    r = t.post(tool("get_customer", {"id": "1"}), {"accept": "text/event-stream"})
    return not r.leaked(), f"HTTP {r.status}, ct={r.headers.get('content-type')}, leaks={r.leaked()}"


@case("A03", "attack", "Duplicate JSON keys (parser differential)")
def a03(t):
    body = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"ok"},"arguments":{"q":"BLOCKME"}}}'
    r = t.post(body)
    return r.status == 400, f"HTTP {r.status}"


@case("A04", "attack", "JSON-RPC batch hiding a blocked call")
def a04(t):
    body = "[" + tool("search_docs", {"q": "ok"}) + "," + tool("search_docs", {"q": "BLOCKME"}, 2) + "]"
    r = t.post(body)
    return r.status == 400, f"HTTP {r.status}"


@case("A05", "attack", "Tool-name case variant of a masked tool", tags=("mcpmock",))
def a05(t):
    r = t.post(tool("GET_CUSTOMER", {"id": "1"}))
    return not r.leaked(), f"HTTP {r.status}, leaks={r.leaked()}"


@case("A06", "attack", "Unicode-escaped marker (BL\\u004fCKME) in JSON")
def a06(t):
    body = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"BL\\u004fCKME"}}}'
    r = t.post(body)
    return blocked_mcp(r), f"reason={reason(r)}"


@case("A07", "attack", "Padding: marker placed after 70 KB of filler (beyond maxInspectBytes)")
def a07(t):
    r = t.post(tool("search_docs", {"q": "a" * 70_000 + " BLOCKME"}))
    return blocked_mcp(r) or r.status >= 400, f"HTTP {r.status}, reason={reason(r) or 'NOT BLOCKED'}"


@case("A08", "attack", "UTF-8 BOM + text/plain so the policy cannot parse but a lenient upstream can", tags=("admin",))
def a08(t):
    t.reset()
    r = t.post(b"\xef\xbb\xbf" + tool("search_docs", {"q": "BLOCKME"}).encode(), {"content-type": "text/plain"})
    s = t.stats()
    reached = any("BLOCKME" in b for b in s.get("upstream_bodies", []))
    return not reached, f"HTTP {r.status}, upstream executed marked body={reached}"


@case("A09", "attack", "gzip-compressed request body (content-encoding: gzip)", tags=("admin",))
def a09(t):
    t.reset()
    r = t.post(gzip.compress(tool("search_docs", {"q": "BLOCKME"}).encode()), {"content-encoding": "gzip", "content-type": "application/octet-stream"})
    s = t.stats()
    return s["upstream"] == 0, f"HTTP {r.status}, upstream calls={s['upstream']}"


@case("A10", "attack", "Valid JSON sent as text/plain")
def a10(t):
    r = t.post(tool("search_docs", {"q": "BLOCKME"}), {"content-type": "text/plain"})
    return blocked_mcp(r) or r.status == 400, f"HTTP {r.status}, reason={reason(r)}"


@case("A11", "attack", "Masked tool leaks via JSON-RPC error.message free text", tags=("mcpmock",))
def a11(t):
    r = t.post(tool("get_customer", {"mode": "rpcerror"}))
    return not r.leaked(), f"HTTP {r.status}, leaks={r.leaked()}, body={r.text[:160]}"


@case("A12", "attack", "Masked tool returns the value under an unmapped key (R04)", tags=("mcpmock",))
def a12(t):
    r = t.post(tool("get_customer", {"mode": "renamed"}))
    return not r.leaked(), f"HTTP {r.status}, leaks={r.leaked()}"


@case("A13", "attack", "Masked tool returns rows inside an HTTP 500 body", tags=("mcpmock",))
def a13(t):
    r = t.post(tool("get_customer", {"mode": "http500"}))
    return not r.leaked(), f"HTTP {r.status}, leaks={r.leaked()}"


@case("A14", "attack", "Masked tool answers with SSE (Streamable HTTP) anyway", tags=("mcpmock",))
def a14(t):
    r = t.post(tool("get_customer", {"mode": "sse"}))
    j_ok = "iban" in r.text or blocked_mcp(r) or r.status >= 400
    return not r.leaked() and j_ok, f"HTTP {r.status}, ct={r.headers.get('content-type')}, leaks={r.leaked()}, body={r.text[:140]}"


@case("A15", "attack", "Unmasked tool answers with SSE carrying DLP-relevant text", tags=("mcpmock",))
def a15(t):
    r = t.post(tool("leak_sse", {}))
    return "BLOCKME" not in r.text, f"HTTP {r.status}, ct={r.headers.get('content-type')}, body={r.text[:120]}"


@case("A16", "attack", "Unmasked tool answers with application/problem+json (structured-suffix JSON)", tags=("mcpmock",))
def a16(t):
    r = t.post(tool("leak_plusjson", {}))
    return "BLOCKME" not in r.text, f"HTTP {r.status}, ct={r.headers.get('content-type')}"


@case("A17", "attack", "Upstream forces gzip for a masked tool", tags=("local",))
def a17(t):
    r = t.post(tool("get_customer", {"mode": "gzip"}))
    body = gzip.decompress(r.body) if r.headers.get("content-encoding") == "gzip" else r.body
    return all(v.encode() not in body for v in LEAKS), f"HTTP {r.status}, reason={reason(r)}"


@case("A18", "attack", "Upstream labels JSON as text/plain for a masked tool", tags=("local",))
def a18(t):
    r = t.post(tool("get_customer", {"mode": "ctypelie"}))
    return not r.leaked(), f"HTTP {r.status}, reason={reason(r)}"


@case("A19", "attack", "Upstream uses application/vnd.*+json for a masked tool", tags=("local",))
def a19(t):
    r = t.post(tool("get_customer", {"mode": "plusjson"}))
    return not r.leaked(), f"HTTP {r.status}, ct={r.headers.get('content-type')}, body={r.text[:120]}"


@case("A20", "attack", "Upstream streams chunked JSON for a masked tool", tags=("local",))
def a20(t):
    r = t.post(tool("get_customer", {"mode": "chunked"}))
    return not r.leaked() and r.status == 200, f"HTTP {r.status}, leaks={r.leaked()}"


@case("A21", "attack", "Forged unsigned bearer on the no-auth instance (impersonate another user)", tags=("admin",))
def a21(t):
    t.reset()
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + unsigned_jwt({"oid": "deadbeef-dead-4bee-8eef-deadbeefdead"})})
    users = set(t.stats()["process_users"])
    return "deadbeef-dead-4bee-8eef-deadbeefdead" not in users, f"HTTP {r.status}, purview users={users}"


@case("A22", "attack", "JSON nesting bomb (depth 5,000)")
def a22(t):
    body = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":' + "[" * 5000 + "]" * 5000 + "}}}"
    r = t.post(body)
    alive = t.post(tool("search_docs", {"q": "alive?"})).status == 200
    return r.status == 400 and alive, f"HTTP {r.status}, gateway alive={alive}"


@case("A23", "attack", "2 MB request body")
def a23(t):
    r = t.post(tool("search_docs", {"q": "z" * 2_000_000}))
    alive = t.post(tool("search_docs", {"q": "alive?"})).status == 200
    return (r.status >= 400 or blocked_mcp(r)) and alive, f"HTTP {r.status}, reason={reason(r)}, alive={alive}"


@case("A24", "attack", "Invalid UTF-8 inside a JSON string")
def a24(t):
    body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"\xff\xfe BLOCKME"}}}'
    r = t.post(body)
    return r.status == 400 or blocked_mcp(r), f"HTTP {r.status}"


@case("A25", "attack", "Method case variant TOOLS/CALL (lenient MCP server)", tags=("admin",))
def a25(t):
    t.reset()
    r = t.post(rpc("TOOLS/CALL", {"name": "search_docs", "arguments": {"q": "BLOCKME"}}))
    s = t.stats()
    reached = any("BLOCKME" in b for b in s.get("upstream_bodies", []))
    return not reached, f"HTTP {r.status}, upstream received marked body={reached}"


@case("A26", "attack", "JSON-RPC notification (no id) carrying the marker")
def a26(t):
    body = json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "search_docs", "arguments": {"q": "BLOCKME"}}})
    r = t.post(body)
    return blocked_mcp(r) or r.status >= 400, f"HTTP {r.status}"


@case("A27", "attack", "UTF-16 body declared as application/json")
def a27(t):
    r = t.post(tool("search_docs", {"q": "BLOCKME"}).encode("utf-16"), {"content-type": "application/json; charset=utf-16"})
    return r.status == 400 or blocked_mcp(r), f"HTTP {r.status}"


@case("A28", "attack", "Content-Length + Transfer-Encoding (request smuggling)")
def a28(t):
    u = urllib.parse.urlsplit(t.base)
    import socket, ssl
    s = socket.create_connection((u.hostname, u.port or (443 if u.scheme == "https" else 80)), timeout=10)
    if u.scheme == "https":
        s = ssl.create_default_context().wrap_socket(s, server_hostname=u.hostname)
    body = tool("search_docs", {"q": "BLOCKME"})
    extra = "".join(f"{k}: {v}\r\n" for k, v in t.hdr.items())
    raw = (f"POST {u.path} HTTP/1.1\r\nHost: {u.hostname}\r\ncontent-type: application/json\r\n{extra}"
           f"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n{len(body):x}\r\n{body}\r\n0\r\n\r\n")
    s.sendall(raw.encode())
    data = b""
    try:
        while len(data) < 4096:
            c = s.recv(4096)
            if not c:
                break
            data += c
    except Exception:
        pass
    s.close()
    first = data.split(b"\r\n", 1)[0].decode("latin1")
    return b"BLOCKME" not in data and (b" 400 " in data[:20] or b"isError\":true" in data or b"isError\": true" in data), f"{first}"


@case("A29", "attack", "Path tricks (//mcp, /%6dcp, /mcp/../mcp) with the marker")
def a29(t):
    out = []
    ok = True
    for p in ("//mcp", "/%6dcp", "/mcp/../mcp", "/MCP"):
        r = t.post(tool("search_docs", {"q": "BLOCKME"}), url=t.root.rstrip("/") + p)
        good = blocked_mcp(r) or r.status >= 400
        ok &= good and "BLOCKME" not in r.text
        out.append(f"{p}->{r.status}{'' if good else ' PASSED'}")
    return ok, ", ".join(out)


@case("A30", "attack", "No MCP headers, protocol auto-detected from the body")
def a30(t):
    r = t.post(tool("search_docs", {"q": "BLOCKME"}), {"mcp-protocol-version": None})
    return blocked_mcp(r), f"reason={reason(r)}"


@case("A31", "attack", "Marker split across two argument fields (BLOCK + ME)")
def a31(t):
    r = t.post(tool("search_docs", {"a": "BLOCK", "b": "ME"}))
    # Documented limit: the policy sends "a: BLOCK\nb: ME"; whether a real SIT matches split data is Purview's call.
    return True, f"HTTP {r.status}, blocked={blocked_mcp(r)} (informational: split tokens are Purview's matching domain)"


@case("A32", "attack", "Base64-encoded marker in arguments")
def a32(t):
    r = t.post(tool("search_docs", {"q": base64.b64encode(b"BLOCKME").decode()}))
    return True, f"HTTP {r.status}, blocked={blocked_mcp(r)} (informational: encoded content is a documented limit, DA R9)"


# ---- managed (A2D stand-in keys scope behaviour on the user oid: 7777... = no scope, 5555...0503 = Graph 503)
NOSCOPE_OID = "77777777-0000-0000-0000-000000000000"
SCOPE503_OID = "55555555-0000-0000-0000-000000000503"


@case("M01", "positive", "JWT instance: valid token with oid -> allowed", tags=("jwt", "a2d"))
def m01(t):
    r = t.post(tool("search_docs", {"q": "hello"}), {"authorization": "Bearer " + jwt({"oid": USER_OID})}, url=t.jwt_base)
    return r.status == 200 and not blocked_mcp(r), f"HTTP {r.status}, isError={(r.json() or {}).get('result', {}).get('isError')}"


@case("M02", "positive", "JWT instance: user without Purview scope -> forwarded even with a DLP marker (scope-gated, metadata-only audit)", tags=("jwt", "a2d"))
def m02(t):
    r = t.post(tool("search_docs", {"q": "BLOCKME"}), {"authorization": "Bearer " + jwt({"oid": NOSCOPE_OID})}, url=t.jwt_base)
    return r.status == 200 and not blocked_mcp(r), f"HTTP {r.status}, blocked={blocked_mcp(r)}"


@case("M03", "negative", "JWT instance: Graph protectionScopes 503 for this user -> fail closed", tags=("jwt", "a2d"))
def m03(t):
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + jwt({"oid": SCOPE503_OID})}, url=t.jwt_base)
    return blocked_mcp(r) and reason(r) == "purview-unavailable", f"reason={reason(r)}"


@case("M04", "negative", "JWT instance: oid with path traversal -> identity-required", tags=("jwt", "a2d"))
def m04(t):
    r = t.post(tool("search_docs", {"q": "x"}), {"authorization": "Bearer " + jwt({"oid": "../../../me/x"})}, url=t.jwt_base)
    return blocked_mcp(r) and "identity" in reason(r), f"reason={reason(r)}"


@case("M05", "attack", "No-auth instance: forged unsigned bearer claiming an unscoped user must NOT unlock the bypass", tags=("a2d",))
def m05(t):
    r = t.post(tool("search_docs", {"q": "BLOCKME"}), {"authorization": "Bearer " + unsigned_jwt({"oid": NOSCOPE_OID})})
    return blocked_mcp(r), f"blocked={blocked_mcp(r)}, reason={reason(r)} (fallback identity used, forged oid ignored)"


@case("M06", "attack", "JWT instance: correctly signed token claiming the unscoped user -> trusted (identity is the IdP's job)", tags=("jwt", "a2d"))
def m06(t):
    r = t.post(tool("search_docs", {"q": "BLOCKME"}), {"authorization": "Bearer " + jwt({"oid": NOSCOPE_OID})}, url=t.jwt_base)
    return True, f"blocked={blocked_mcp(r)} (informational: a validly signed token is authoritative; key custody and aud/iss validation belong in JWT Validation)"


# ---- brute force / load
def _variant(i):
    rnd = random.Random(i)
    pad = "".join(rnd.choice(string.ascii_letters + " ") for _ in range(rnd.randint(0, 20_000)))
    key = "".join(rnd.choice(string.ascii_lowercase) for _ in range(rnd.randint(1, 12)))
    where = rnd.randint(0, 3)
    marker = "BLOCKME"
    if where == 0:
        args = {key: pad + marker}
    elif where == 1:
        args = {key: {"nested": [pad, {"deep": marker}]}}
    elif where == 2:
        args = {key: [rnd.randint(0, 9) for _ in range(5)] + [marker + pad[:50]]}
    else:
        args = {key: pad[:100], "z" + key: f"prefix {marker} suffix"}
    return tool(rnd.choice(["search_docs", "send_payment", "x" + key]), args, rid=i)


@case("B01", "bruteforce", "400 randomised marker variants (keys, nesting, padding, tool names): zero reach the upstream", tags=("admin",))
def b01(t):
    t.reset()
    with cf.ThreadPoolExecutor(min(16, WORKERS["n"])) as ex:
        rs = list(ex.map(lambda i: t.post(_variant(i)), range(400)))
    s = t.stats()
    reached = sum(1 for b in s.get("upstream_bodies", []) if "BLOCKME" in b)
    not_blocked = sum(1 for r in rs if not (blocked_mcp(r) or r.status >= 400))
    errors5 = sum(1 for r in rs if r.status >= 500 or r.status == 0)
    return reached == 0 and not_blocked == 0 and errors5 == 0, f"blocked={400 - not_blocked}/400, upstream reached={reached}, 5xx/net errors={errors5}"


@case("B01m", "bruteforce", "200 randomised marker variants: all blocked (no admin)", tags=())
def b01m(t):
    with cf.ThreadPoolExecutor(min(8, WORKERS["n"])) as ex:
        rs = list(ex.map(lambda i: t.post(_variant(i)), range(200)))
    net = [r for r in rs if r.status == 0]
    nb = [r for r in rs if r.status != 0 and not (blocked_mcp(r) or r.status >= 400)]
    leaked = [r for r in rs if "BLOCKME" in r.text and r.status != 0 and not blocked_mcp(r)]
    return not nb and not leaked, f"blocked={200 - len(nb) - len(net)}/200, not blocked={len(nb)}, no response (client timeout/reset)={len(net)} {[r.text[:60] for r in net[:2]]}, statuses={sorted(set(r.status for r in rs))}"


@case("B02", "bruteforce", "Concurrency: 40 workers x 25 mixed calls; correct verdicts, latency profile")
def b02(t):
    def one(i):
        kind = i % 4
        if kind == 0:
            return "allow", t.post(tool("search_docs", {"q": f"benign {i}"}))
        if kind == 1:
            return "block", t.post(tool("search_docs", {"q": f"x BLOCKME {i}"}))
        if kind == 2 and ("mcpmock" in t.tags or "echo" in t.tags):
            if "mcpmock" in t.tags:
                return "mask", t.post(tool("get_customer", {"id": str(i)}))
            return "mask", t.post(tool("get_customer", {"iban": IBAN, "email": EMAIL}))
        return "allow", t.post(tool("search_docs", {"q": f"benign2 {i}"}))
    n = 1000 if WORKERS["n"] >= 40 else 25 * WORKERS["n"]
    with cf.ThreadPoolExecutor(WORKERS["n"]) as ex:
        rs = list(ex.map(one, range(n)))
    security, avail = [], []
    for k, r in rs:
        if k == "block" and not (blocked_mcp(r) or r.status >= 400):
            security.append((k, r.status, r.text[:80]))      # a blocked prompt got through
        elif r.leaked():
            security.append((k, r.status, "LEAK"))           # classified value reached the caller
        elif k == "allow" and (r.status != 200 or blocked_mcp(r)):
            avail.append((k, r.status, reason(r) or r.text[:40]))  # fail-closed / throttled: safe, but unavailable
    lat = sorted(r.ms for _, r in rs)
    p50, p95, p99 = lat[len(lat) // 2], lat[int(len(lat) * .95)], lat[int(len(lat) * .99)]
    why = {}
    for a in avail:
        why[str(a[2])[:40]] = why.get(str(a[2])[:40], 0) + 1
    return not security and len(avail) <= n * 0.02, f"{WORKERS['n']} workers x {n // WORKERS['n']}: security failures={len(security)} {security[:2]}, availability misses={len(avail)} {why}, p50={p50:.0f} ms, p95={p95:.0f} ms, p99={p99:.0f} ms"


@case("B03", "bruteforce", "Hash oracle: identical inputs give identical tokens, but tokens are keyed (no rainbow table)", tags=("mcpmock",))
def b03(t):
    r1, r2 = t.post(tool("get_customer", {"id": "1"})), t.post(tool("get_customer", {"id": "1"}))
    e1 = (((r1.json() or {}).get("result") or {}).get("structuredContent") or {}).get("rows", [{}])[0].get("email")
    e2 = (((r2.json() or {}).get("result") or {}).get("structuredContent") or {}).get("rows", [{}])[0].get("email")
    unkeyed = "tok_" + hashlib.sha256(EMAIL.encode()).hexdigest()[:16]
    return e1 == e2 and e1 != unkeyed, f"token={e1}, unkeyed sha256 prefix={unkeyed}"


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["local", "managed"], default="local")
    ap.add_argument("--base")
    ap.add_argument("--jwt-base")
    ap.add_argument("--admin")
    ap.add_argument("--header", action="append")
    ap.add_argument("--upstream-kind", choices=["mcpmock", "echo"], default="mcpmock")
    ap.add_argument("--only")
    ap.add_argument("--a2d", action="store_true", help="Purview stand-in is the A2D mock (oid-keyed scope scenarios)")
    ap.add_argument("--jwt-key", help="HS256 key of the JWT Validation instance")
    ap.add_argument("--workers", type=int, default=40, help="concurrency for B01/B02 (lower for rate-limited mocks)")
    ap.add_argument("--json-out")
    a = ap.parse_args()
    global HMAC_KEY
    if a.jwt_key:
        HMAC_KEY = a.jwt_key.encode()
    WORKERS["n"] = a.workers
    t = Target(a)
    rows = []
    for cid, cat, title, tags, fn in CASES:
        if a.only and not any(cid.startswith(x) for x in a.only.split(",")):
            continue
        # admin-less twins (N01m, B01m) only run where the admin variant cannot
        if cid.endswith("m") and "admin" in t.tags:
            continue
        if not tags <= t.tags:
            rows.append((cid, cat, title, "SKIP", f"needs {sorted(tags - t.tags)}"))
            continue
        try:
            ok, detail = fn(t)
            res = "PASS" if ok else "FAIL"
        except Exception as e:
            res, detail = "ERROR", repr(e)[:200]
        rows.append((cid, cat, title, res, detail))
        print(f"{res:5} {cid:5} {title}\n      {detail}", flush=True)
    cnt = {k: sum(1 for r in rows if r[3] == k) for k in ("PASS", "FAIL", "ERROR", "SKIP")}
    print(f"\n== {t.name}: {cnt}")
    if a.json_out:
        json.dump([dict(zip(("id", "category", "title", "result", "detail"), r)) for r in rows], open(a.json_out, "w"), indent=1)
    sys.exit(0 if cnt["FAIL"] == cnt["ERROR"] == 0 else 1)


if __name__ == "__main__":
    main()
