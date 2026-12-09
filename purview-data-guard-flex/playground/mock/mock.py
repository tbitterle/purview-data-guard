#!/usr/bin/env python3
# Copyright 2026 The purview-data-guard authors. Licensed under Apache-2.0.
"""Local stand-in for Microsoft Entra (token), Microsoft Graph (Purview data security APIs),
the Purview Data Map (Atlas v2) and a small MCP / LLM upstream. Stdlib only.

Behaviour is driven by markers in the evaluated text, so one gateway config covers all cases:
  BLOCKME   -> processContent returns restrictAccess/block
  SLOWME    -> processContent sleeps 3 s (gateway timeout)
  FAIL500   -> processContent returns 500
  RATE429   -> processContent returns 429
  GARBAGE   -> processContent returns non-JSON
  SCOPEMOD  -> processContent returns protectionScopeState=modified
Admin:  GET /__stats   POST /__reset   POST /__scenario {"tokenStatus":401,"atlasStatus":503,...}
"""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
STATS = {"token": 0, "scopes": 0, "process": 0, "atlas": 0, "upstream": 0, "process_activities": [], "process_users": [], "last_process_text": ""}
SCEN = {"tokenStatus": 200, "scopesStatus": 200, "atlasStatus": 200, "noScope": False}

ALLOW = {"protectionScopeState": "notModified", "policyActions": [], "processingErrors": []}
DENY = {"protectionScopeState": "notModified", "processingErrors": [],
        "policyActions": [{"@odata.type": "#microsoft.graph.restrictAccessAction", "action": "restrictAccess", "restrictionAction": "block"}]}

ATLAS = {
    "entity": {"typeName": "azure_sql_table", "guid": "t1", "attributes": {"qualifiedName": "mssql://sql.contoso.example/crm/dbo/customers", "name": "customers"}},
    "referredEntities": {
        "c1": {"typeName": "azure_sql_column", "attributes": {"name": "iban"}, "classifications": [{"typeName": "MICROSOFT.FINANCIAL.EU.IBAN"}]},
        "c2": {"typeName": "azure_sql_column", "attributes": {"name": "email"}, "classifications": [{"typeName": "MICROSOFT.PERSONAL.EMAIL"}]},
        "c3": {"typeName": "azure_sql_column", "attributes": {"name": "card"}, "classifications": [{"typeName": "MICROSOFT.FINANCIAL.CREDIT_CARD_NUMBER"}]},
        "c4": {"typeName": "azure_sql_column", "attributes": {"name": "region"}, "classifications": []},
        "c0": {"typeName": "azure_sql_column", "attributes": {"name": "name"}, "classifications": []},
        "c6": {"typeName": "azure_sql_column", "attributes": {"name": "product"}, "classifications": []},
        "c5": {"typeName": "azure_sql_column", "attributes": {"name": "formula"}, "classifications": [{"typeName": "ALTURA.TRADE_SECRET"}]},
    },
}

ROWS = [{"name": "Anna Muster", "iban": "CH9300762011623852957", "email": "anna@contoso.example", "card": "4111111111111234", "region": "CH"}]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    def _send(self, status, body, ctype="application/json", extra=None):
        data = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode()
        # one write + TCP_NODELAY: avoids Nagle / delayed-ACK stalls (~40 ms per hop) in latency measurements
        self.send_response(status)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self._headers_buffer.append(b"\r\n")
        self._headers_buffer.append(bytes(data))
        self.wfile.write(b"".join(self._headers_buffer))
        self._headers_buffer = []

    def _body(self):
        n = int(self.headers.get("content-length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        host = (self.headers.get("host") or "").split(":")[0]
        if self.path.startswith("/__stats"):
            with LOCK:
                return self._send(200, STATS)
        if host.startswith("purview") and "/datamap/api/atlas/v2/entity/uniqueAttribute/type/" in self.path:
            with LOCK:
                STATS["atlas"] += 1
                st = SCEN["atlasStatus"]
            if not self.headers.get("authorization", "").startswith("Bearer purview-"):
                return self._send(401, {"error": "wrong audience"})
            return self._send(st, ATLAS if st == 200 else {"errorCode": "ATLAS-503"})
        return self._send(404, {"error": "not found", "path": self.path})

    def do_POST(self):
        host = (self.headers.get("host") or "").split(":")[0]
        raw = self._body()
        if self.path.startswith("/__reset"):
            with LOCK:
                for k in ("token", "scopes", "process", "atlas", "upstream"):
                    STATS[k] = 0
                STATS["process_activities"] = []
                STATS["process_users"] = []
                STATS["upstream_bodies"] = []
                STATS["activities"] = 0
                STATS["contract_errors"] = 0
                STATS["process_headers"] = []
                SCEN.update({"tokenStatus": 200, "scopesStatus": 200, "atlasStatus": 200, "noScope": False})
            return self._send(200, {"ok": True})
        if self.path.startswith("/__scenario"):
            with LOCK:
                SCEN.update(json.loads(raw or b"{}"))
            return self._send(200, SCEN)

        # ---- Entra token endpoint
        if host.startswith("login"):
            with LOCK:
                STATS["token"] += 1
                st = SCEN["tokenStatus"]
            form = raw.decode()
            if "client_secret=s3cr3t" not in form:
                return self._send(401, {"error": "invalid_client"})
            aud = "purview" if "purview.azure.net" in form else "graph"
            if st != 200:
                return self._send(st, {"error": "temporarily_unavailable"})
            return self._send(200, {"token_type": "Bearer", "expires_in": 3599, "access_token": f"{aud}-token-{STATS['token']}"})

        # ---- Microsoft Graph
        if host.startswith("graph"):
            if not self.headers.get("authorization", "").startswith("Bearer graph-"):
                return self._send(401, {"error": {"code": "InvalidAuthenticationToken"}})
            if self.path.endswith("/protectionScopes/compute"):
                with LOCK:
                    STATS["scopes"] += 1
                    st, none = SCEN["scopesStatus"], SCEN["noScope"]
                if st != 200:
                    return self._send(st, {"error": {"code": "serviceUnavailable"}})
                val = [] if none else [{"activities": "uploadText,downloadText", "executionMode": "evaluateInline",
                                        "locations": [{"@odata.type": "#microsoft.graph.policyLocationApplication", "value": "00000000-aaaa-bbbb-cccc-000000000001"}], "policyActions": []}]
                return self._send(200, {"value": val}, extra={"etag": '"scope-1"'})
            if self.path.endswith("/activities/contentActivities"):
                # Graph v1.0 contentActivity entity: {id, userId, scopeIdentifier, contentMetadata}.
                # Strict like Graph: an unknown wrapper (e.g. contentToProcess) is a 400.
                body = json.loads(raw or b"{}")
                user = self.path.split("/users/")[1].split("/")[0]
                bad = [k for k in body if k not in ("id", "userId", "scopeIdentifier", "contentMetadata")]
                meta = body.get("contentMetadata") or {}
                if bad or not meta or body.get("userId") != user or any("content" in e for e in meta.get("contentEntries", [])):
                    with LOCK:
                        STATS["contract_errors"] = STATS.get("contract_errors", 0) + 1
                    return self._send(400, {"error": {"code": "BadRequest", "message": f"contentActivity shape: unknown={bad}"}})
                with LOCK:
                    STATS.setdefault("activities", 0)
                    STATS["activities"] += 1
                return self._send(201, {"id": "act-1"})
            if self.path.endswith("/processContent"):
                body = json.loads(raw or b"{}")
                with LOCK:
                    STATS.setdefault("process_headers", []).append(
                        {"if-none-match": self.headers.get("if-none-match"), "prefer": self.headers.get("prefer")})
                if list(body) != ["contentToProcess"]:
                    with LOCK:
                        STATS["contract_errors"] = STATS.get("contract_errors", 0) + 1
                    return self._send(400, {"error": {"code": "BadRequest", "message": "processContent takes contentToProcess only"}})
                ctp = body.get("contentToProcess", {})
                text = ctp.get("contentEntries", [{}])[0].get("content", {}).get("data", "")
                user = self.path.split("/users/")[1].split("/")[0]
                with LOCK:
                    STATS["process"] += 1
                    STATS["process_activities"].append(ctp.get("activityMetadata", {}).get("activity"))
                    STATS["process_users"].append(user)
                    STATS["last_process_text"] = text[:500]
                if "SLOWME" in text:
                    time.sleep(3)
                    return self._send(200, ALLOW)
                if "FAIL500" in text:
                    return self._send(500, {"error": {"code": "generalException"}})
                if "RATE429" in text:
                    return self._send(429, {"error": {"code": "TooManyRequests"}}, extra={"retry-after": "5"})
                if "GARBAGE" in text:
                    return self._send(200, b"<html>oops</html>", ctype="text/html")
                if "SCOPEMOD" in text:
                    return self._send(200, {**ALLOW, "protectionScopeState": "modified"})
                return self._send(200, DENY if "BLOCKME" in text else ALLOW)
            return self._send(404, {"error": "nf"})

        # ---- Upstream: MCP server + OpenAI-compatible LLM + REST
        with LOCK:
            STATS["upstream"] += 1
            STATS.setdefault("upstream_bodies", []).append(raw[:200].decode("utf-8", "replace"))
        try:
            req = json.loads(raw or b"{}")
        except Exception:
            return self._send(400, {"error": "bad json"})
        if self.path.startswith("/v1/chat/completions"):
            last = req.get("messages", [{}])[-1].get("content", "")
            return self._send(200, {"id": "c1", "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant", "content": f"echo: {last}"}}]})
        method = req.get("method")
        rid = req.get("id")
        if method == "tools/list":
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "get_customer"}, {"name": "search_docs"}, {"name": "get_recipe"}]}})
        if method == "tools/call":
            name = req["params"]["name"]
            args = req["params"].get("arguments", {})
            if name == "get_customer":
                mode = args.get("mode", "")
                if mode == "renamed":   # R04: classified value under an unmapped key
                    return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps([{"acct": ROWS[0]["iban"]}])}]}})
                if mode == "rpcerror":  # free text in a JSON-RPC error
                    return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": f"lookup failed for {ROWS[0]['iban']}", "data": {"iban": ROWS[0]["iban"]}}})
                if mode == "http500":   # data inside an HTTP error body
                    return self._send(500, {"error": "db", "rows": ROWS})
                if mode == "http500text":
                    return self._send(500, f"stack trace row={ROWS[0]['iban']}".encode(), ctype="text/plain")
                if mode == "sse":       # Streamable HTTP single-event response
                    ev = json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(ROWS)}], "structuredContent": {"rows": ROWS}}})
                    return self._send(200, f"event: message\nid: 1\ndata: {ev}\n\n".encode(), ctype="text/event-stream")
                if mode == "gzip":
                    import gzip
                    return self._send(200, gzip.compress(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(ROWS)}]}}).encode()), extra={"content-encoding": "gzip"})
                if mode == "ctypelie":
                    return self._send(200, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"rows": ROWS}}}).encode(), ctype="text/plain")
                if mode == "plusjson":
                    return self._send(200, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"rows": ROWS}}}).encode(), ctype="application/vnd.altura+json")
                if mode == "chunked":
                    data = json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"rows": ROWS}}}).encode()
                    self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("transfer-encoding", "chunked"); self.end_headers()
                    for i in range(0, len(data), 40):
                        c = data[i:i+40]; self.wfile.write(f"{len(c):x}\r\n".encode() + c + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n"); return
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(ROWS)}], "structuredContent": {"rows": ROWS}, "isError": False}})
            if name == "get_recipe":
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps([{"product": "X1", "formula": "secret mix"}])}], "isError": False}})
            if name == "leak_tool":   # unmasked tool whose output trips response DLP
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "internal memo BLOCKME"}]}})
            if name == "leak_sse":
                ev = json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "internal memo BLOCKME"}]}})
                return self._send(200, f"event: message\ndata: {ev}\n\n".encode(), ctype="text/event-stream")
            if name == "leak_plusjson":
                return self._send(200, json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "internal memo BLOCKME"}]}}).encode(), ctype="application/problem+json")
            if name == "stream_tool":
                data = f'event: message\ndata: {json.dumps({"jsonrpc":"2.0","id":rid,"result":{"content":[{"type":"text","text":"streamed CH9300762011623852957"}]}})}\n\n'.encode()
                return self._send(200, data, ctype="text/event-stream")
            if name == "big_tool":
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "x" * 2_000_000}]}})
            # search_docs and anything else: echo the query back (lets response-side markers work)
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"result for {args.get('q', '')} {args.get('echo', '')}"}], "isError": False}})
        return self._send(200, {"ok": True, "echo": req})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        import socket
        super().server_bind()
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def get_request(self):
        import socket
        conn, addr = super().get_request()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return conn, addr


if __name__ == "__main__":
    Server(("0.0.0.0", 80), H).serve_forever()
