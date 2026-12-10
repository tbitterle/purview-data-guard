#!/usr/bin/env python3
"""Microsoft Graph v1.0 contract check for purview-data-guard (stdlib only).

Validates the policy's real outbound bodies (dumped by the ignored cargo test
`dump_contract_payloads`) and the stand-in responses (unit-test + playground mock) against the
public Graph v1.0 CSDL ($metadata). No tenant and no credentials are needed.

  curl -s -o /tmp/graph-v1.xml 'https://graph.microsoft.com/v1.0/$metadata'
  PDG_DUMP=$PWD/playground/contract/policy-payloads.json cargo test dump_contract -- --ignored
  python3 -I playground/contract/graph_contract.py --csdl /tmp/graph-v1.xml \
      --payloads playground/contract/policy-payloads.json

Checks per object: unknown properties, missing non-nullable properties, primitive types,
enum and flag-enum members, Collection vs single, @odata.type resolution and derivation,
and abstract types without a concrete @odata.type. Exit code 1 on any contract error.
"""
import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET

NS = "{http://docs.oasis-open.org/odata/ns/edm}"
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
DTO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$")


class Model:
    def __init__(self, path):
        root = ET.parse(path).getroot()
        self.types, self.enums, self.actions = {}, {}, {}
        self.alias = {s.get("Alias"): s.get("Namespace") for s in root.iter(NS + "Schema") if s.get("Alias")}
        n = self.norm
        for schema in root.iter(NS + "Schema"):
            ns = schema.get("Namespace")
            for kind in ("ComplexType", "EntityType"):
                for t in schema.findall(NS + kind):
                    props = {p.get("Name"): (n(p.get("Type")), p.get("Nullable", "true") != "false")
                             for p in t.findall(NS + "Property")}
                    keys = [k.get("Name") for k in t.findall(f"{NS}Key/{NS}PropertyRef")]
                    self.types[f"{ns}.{t.get('Name')}"] = {
                        "kind": kind, "base": n(t.get("BaseType")), "abstract": t.get("Abstract") == "true",
                        "props": props, "keys": keys,
                        "open": t.get("OpenType") == "true",
                        "nav": {n.get("Name") for n in t.findall(NS + "NavigationProperty")},
                    }
            for e in schema.findall(NS + "EnumType"):
                self.enums[f"{ns}.{e.get('Name')}"] = {"flags": e.get("IsFlags") == "true",
                                                       "members": {m.get("Name") for m in e.findall(NS + "Member")}}
            for a in schema.findall(NS + "Action"):
                params = [(p.get("Name"), n(p.get("Type")), p.get("Nullable", "true") != "false") for p in a.findall(NS + "Parameter")]
                rt = a.find(NS + "ReturnType")
                self.actions.setdefault(a.get("Name"), []).append(
                    {"bound": a.get("IsBound") == "true", "params": params, "returns": n(rt.get("Type")) if rt is not None else None})

    def norm(self, ty):
        """Resolve schema aliases (graph. -> microsoft.graph.), also inside Collection(...)."""
        if not ty:
            return ty
        if ty.startswith("Collection("):
            return f"Collection({self.norm(ty[len('Collection('):-1])})"
        head, _, rest = ty.partition(".")
        return f"{self.alias[head]}.{rest}" if rest and head in self.alias else ty

    def chain(self, name):
        out = []
        while name and name in self.types:
            out.append(name)
            name = self.types[name]["base"]
        return out

    def all_props(self, name):
        props, nav = {}, set()
        for t in reversed(self.chain(name)):
            props.update(self.types[t]["props"])
            nav |= self.types[t]["nav"]
        return props, nav

    def action(self, name, binding):
        for a in self.actions.get(name, []):
            if a["bound"] and a["params"] and a["params"][0][1] == binding:
                return a
        raise KeyError(f"action {name} bound to {binding} not in CSDL")


class Checker:
    def __init__(self, model):
        self.m = model
        self.errors, self.warnings = [], []

    def err(self, path, msg):
        self.errors.append(f"{path}: {msg}")

    def value(self, v, ty, path, nullable=True, entity_create=False):
        if v is None:
            if not nullable:
                self.err(path, f"null for non-nullable {ty}")
            return
        if ty.startswith("Collection("):
            if not isinstance(v, list):
                return self.err(path, f"expected array for {ty}")
            inner = ty[len("Collection("):-1]
            for i, x in enumerate(v):
                self.value(x, inner, f"{path}[{i}]", nullable=False)
            return
        if ty.startswith("Edm."):
            return self.primitive(v, ty, path)
        if ty in self.m.enums:
            return self.enum(v, ty, path)
        if ty in self.m.types:
            return self.obj(v, ty, path, entity_create)
        self.warnings.append(f"{path}: type {ty} not resolved")

    def primitive(self, v, ty, path):
        ok = {
            "Edm.String": isinstance(v, str), "Edm.Binary": isinstance(v, str),
            "Edm.Boolean": isinstance(v, bool),
            "Edm.Int32": isinstance(v, int) and not isinstance(v, bool),
            "Edm.Int64": isinstance(v, int) and not isinstance(v, bool),
            "Edm.Guid": isinstance(v, str) and bool(GUID.match(v)),
            "Edm.DateTimeOffset": isinstance(v, str) and bool(DTO.match(v)),
        }.get(ty)
        if ok is None:
            self.warnings.append(f"{path}: primitive {ty} not checked")
        elif not ok:
            self.err(path, f"{json.dumps(v)[:60]} is not a valid {ty}")

    def enum(self, v, ty, path):
        e = self.m.enums[ty]
        if not isinstance(v, str):
            return self.err(path, f"enum {ty} must be a string")
        parts = [p.strip() for p in v.split(",")] if e["flags"] else [v]
        for p in parts:
            if p not in e["members"]:
                self.err(path, f"'{p}' is not a member of {ty}")

    def obj(self, v, declared, path, entity_create=False):
        if not isinstance(v, dict):
            return self.err(path, f"expected object for {declared}")
        ty = declared
        odt = v.get("@odata.type")
        if odt is not None:
            ty = self.m.norm(odt.lstrip("#"))
            if ty not in self.m.types:
                return self.err(path, f"@odata.type {odt} not in CSDL")
            if declared not in self.m.chain(ty):
                return self.err(path, f"@odata.type {ty} does not derive from {declared}")
        if self.m.types[ty]["abstract"]:
            self.err(path, f"{ty} is abstract: a concrete @odata.type is required")
        props, nav = self.m.all_props(ty)
        for k, x in v.items():
            if k.startswith("@odata."):
                continue
            if k not in props:
                if k in nav:
                    self.err(path, f"'{k}' is a navigation property of {ty}, not a body property")
                elif not self.m.types[ty]["open"]:
                    self.err(path, f"unknown property '{k}' for {ty}")
                continue
            pty, pnull = props[k]
            self.value(x, pty, f"{path}.{k}", nullable=pnull)
        keys = set()
        for t in self.m.chain(ty):
            keys |= set(self.m.types[t]["keys"])
        for k, (pty, pnull) in props.items():
            if pnull or k in v or pty.startswith("Collection("):
                continue
            if entity_create and k in keys:
                continue
            self.err(path, f"missing non-nullable property '{k}' ({pty}) of {ty}")

    def action_body(self, body, action, binding, path):
        a = self.m.action(action, binding)
        params = {n: (t, nl) for n, t, nl in a["params"][1:]}
        if not isinstance(body, dict):
            return self.err(path, "action body must be an object")
        for k, x in body.items():
            if k not in params:
                self.err(path, f"unknown action parameter '{k}' for {action} (expected one of {sorted(params)})")
                continue
            self.value(x, params[k][0], f"{path}.{k}", nullable=params[k][1])
        for k, (t, nl) in params.items():
            if not nl and k not in body:
                self.err(path, f"missing non-nullable parameter '{k}' of {action}")
        return a["returns"]


# Stand-in responses that must also match the contract (unit-test mock + playground mock).
ALLOW = {"protectionScopeState": "notModified", "policyActions": [], "processingErrors": []}
DENY = {"protectionScopeState": "notModified", "processingErrors": [],
        "policyActions": [{"@odata.type": "#microsoft.graph.restrictAccessAction", "action": "restrictAccess", "restrictionAction": "block"}]}
BLOCK_ACCESS = {"protectionScopeState": "notModified", "processingErrors": [],
                "policyActions": [{"@odata.type": "#microsoft.graph.dlpActionInfo", "action": "blockAccess"}]}
SCOPES = [{"activities": "uploadText,downloadText", "executionMode": "evaluateInline",
           "locations": [{"@odata.type": "#microsoft.graph.policyLocationApplication", "value": "00000000-aaaa-bbbb-cccc-000000000001"}],
           "policyActions": []},
          {"activities": "uploadText", "executionMode": "evaluateOffline",
           "locations": [{"@odata.type": "#microsoft.graph.policyLocationApplication", "value": "app-1"}],
           "policyActions": [{"@odata.type": "#microsoft.graph.restrictAccessAction", "action": "restrictAccess", "restrictionAction": "block"}]}]


def self_test(m, d):
    import copy
    pc = d["processContent"][0]
    ca = d["contentActivities"][0]
    out = []

    def run(name, fn, kind):
        ch = Checker(m)
        b = copy.deepcopy(pc if kind == "pc" else ca)
        fn(b)
        if kind == "pc":
            ch.action_body(b, "processContent", "microsoft.graph.userDataSecurityAndGovernance", name)
        else:
            ch.obj(b, "microsoft.graph.contentActivity", name, entity_create=True)
        out.append((name, len(ch.errors)))

    def old_wrapper(b):  # the pre-fix policy body: contentToProcess instead of contentMetadata
        b["contentToProcess"] = b.pop("contentMetadata")
    run("activities-contentToProcess-wrapper", old_wrapper, "ca")
    run("pc-unknown-property", lambda b: b["contentToProcess"].update({"foo": 1}), "pc")
    run("pc-missing-deviceMetadata", lambda b: b["contentToProcess"].pop("deviceMetadata"), "pc")
    run("pc-bad-activity-enum", lambda b: b["contentToProcess"]["activityMetadata"].update({"activity": "uploadPrompt"}), "pc")
    run("pc-abstract-entry", lambda b: b["contentToProcess"]["contentEntries"][0].pop("@odata.type"), "pc")
    run("pc-wrong-derived-type", lambda b: b["contentToProcess"]["contentEntries"][0].update({"@odata.type": "#microsoft.graph.user"}), "pc")
    run("pc-isTruncated-string", lambda b: b["contentToProcess"]["contentEntries"][0].update({"isTruncated": "false"}), "pc")
    run("pc-bad-datetime", lambda b: b["contentToProcess"]["contentEntries"][0].update({"createdDateTime": "yesterday"}), "pc")
    run("pc-missing-identifier", lambda b: b["contentToProcess"]["contentEntries"][0].pop("identifier"), "pc")
    run("pc-entries-not-array", lambda b: b["contentToProcess"].update({"contentEntries": b["contentToProcess"]["contentEntries"][0]}), "pc")
    run("pc-unknown-action-param", lambda b: b.update({"userId": "x"}), "pc")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csdl", required=True)
    ap.add_argument("--payloads", required=True)
    ap.add_argument("--json-out")
    ap.add_argument("--a2d-mock", help="export of the A2D REST mock scenarios (a2d-purview-mock.json)")
    a = ap.parse_args()
    m = Model(a.csdl)
    c = Checker(m)
    with open(a.payloads) as f:
        d = json.load(f)
    counts = {}
    for i, b in enumerate(d.get("compute", [])):
        c.action_body(b, "compute", "microsoft.graph.userProtectionScopeContainer", f"compute[{i}]")
        counts["compute"] = counts.get("compute", 0) + 1
    for i, b in enumerate(d.get("processContent", [])):
        c.action_body(b, "processContent", "microsoft.graph.userDataSecurityAndGovernance", f"processContent[{i}]")
        counts["processContent"] = counts.get("processContent", 0) + 1
    for i, b in enumerate(d.get("contentActivities", [])):
        c.obj(b, "microsoft.graph.contentActivity", f"contentActivities[{i}]", entity_create=True)
        counts["contentActivities"] = counts.get("contentActivities", 0) + 1
    rt_pc = m.action("processContent", "microsoft.graph.userDataSecurityAndGovernance")["returns"]
    rt_sc = m.action("compute", "microsoft.graph.userProtectionScopeContainer")["returns"]
    for name, r in (("ALLOW", ALLOW), ("DENY", DENY), ("BLOCK_ACCESS", BLOCK_ACCESS)):
        c.value(r, rt_pc, f"standin.processContent.{name}", nullable=False)
    c.value(SCOPES, rt_sc, "standin.compute.value", nullable=False)
    counts["standin"] = 4
    if a.a2d_mock:
        with open(a.a2d_mock) as f:
            mock = json.load(f)
        n = 0
        for ep in mock["endpoints"]:
            for sc in ep["scenarios"]:
                if sc["statusCode"] != 200:
                    continue
                try:
                    body = json.loads(sc["body"])
                except ValueError:
                    continue  # deliberate garbage scenario (fail-closed test)
                where = f"a2d.{ep['path'].rsplit('/', 1)[-1]}.{sc['name']}"
                if ep["path"].endswith("/processContent"):
                    c.value(body, rt_pc, where, nullable=False)
                elif ep["path"].endswith("/compute"):
                    c.value(body.get("value"), rt_sc, where, nullable=False)
                else:
                    continue
                n += 1
        counts["a2d"] = n
    # Mutation self-test: every known-bad variant must be rejected, or the check is meaningless.
    mutations = self_test(m, d)
    counts["mutations"] = len(mutations)
    for name, n_err in mutations:
        if n_err == 0:
            c.err(f"self-test.{name}", "mutation NOT detected (validator too lax)")
    res = {"checked": counts, "errors": c.errors, "warnings": c.warnings,
           "returns": {"processContent": rt_pc, "compute": rt_sc}}
    print(json.dumps(res, indent=1))
    if a.json_out:
        with open(a.json_out, "w") as f:
            json.dump(res, f, indent=1)
    sys.exit(1 if c.errors else 0)


if __name__ == "__main__":
    main()
