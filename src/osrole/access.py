"""OpenSearch role mapping and document level security: parse to audit."""

from __future__ import annotations

import re

ERROR = "invalid role access"
STAGES = ("parse", "map", "resolve", "filter", "audit")
PERMISSIONS = ("all", "read", "write", "delete", "manage")
IMPLIED = {"all": {"read", "write", "delete", "manage"}, "write": {"delete"}}
MAX_ROLES = 16
MAX_BACKEND = 16
MAX_RULES = 16
MAX_RULES_PER_RULE = 8
MAX_FIELDS = 32
MAX_DLS = 8
MAX_FLS = 32
MAX_ATTRIBUTES = 8
NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,31}$")
BACKEND = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
FIELD = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
PATTERN = re.compile(r"^[a-z0-9*._-]{1,64}$")
RULE_KEYS = ("role", "backend_roles", "and_backend_roles")
USER_KEYS = ("name", "backend_roles", "attributes")
CATALOG_KEYS = ("cluster", "index")
INDEX_KEYS = ("pattern", "permissions", "dls", "fls")
TERM_KEYS = ("field", "value")
BUNDLE_KEYS = ("user", "mapping", "catalog", "index", "fields", "doc")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def profile():
    """Report the mapping vocabulary and the access budgets."""
    return {
        "stages": list(STAGES),
        "permissions": list(PERMISSIONS),
        "implied": {name: sorted(items) for name, items in IMPLIED.items()},
        "max_roles": MAX_ROLES,
        "max_rules": MAX_RULES,
        "max_backend_roles": MAX_BACKEND,
        "max_fields": MAX_FIELDS,
    }


def _rejected(stage, reason, user=None, roles=None):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "user": user,
        "roles": sorted(roles or []),
        "permissions": [],
        "fields": [],
        "audit": [],
    }


def parse_user(document):
    """Validate the authenticated principal and normalize its backend roles."""
    _mapping(document, USER_KEYS)
    name = document["name"]
    if not isinstance(name, str) or NAME.match(name) is None:
        _fail()
    backend = document["backend_roles"]
    if not isinstance(backend, list) or len(backend) > MAX_BACKEND:
        _fail()
    if len(set(backend)) != len(backend):
        _fail()
    for role in backend:
        if not isinstance(role, str) or BACKEND.match(role) is None:
            _fail()
    attributes = document["attributes"]
    if not isinstance(attributes, dict) or len(attributes) > MAX_ATTRIBUTES:
        _fail()
    for key, value in attributes.items():
        if not isinstance(key, str) or FIELD.match(key) is None:
            _fail()
        if not isinstance(value, str) or len(value) > 64:
            _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "user": name,
        "backend_roles": list(backend),
        "attributes": dict(attributes),
        "roles": [],
        "permissions": [],
        "fields": [],
        "audit": [],
    }


def _rule(value):
    _mapping(value, RULE_KEYS)
    role = value["role"]
    if not isinstance(role, str) or BACKEND.match(role) is None:
        _fail()
    backend = value["backend_roles"]
    and_backend = value["and_backend_roles"]
    if not isinstance(backend, list) or not 1 <= len(backend) <= MAX_RULES_PER_RULE:
        _fail()
    if not isinstance(and_backend, list) or len(and_backend) > MAX_RULES_PER_RULE:
        _fail()
    for item in backend:
        if not isinstance(item, str) or (item != "*" and BACKEND.match(item) is None):
            _fail()
    for item in and_backend:
        if not isinstance(item, str) or BACKEND.match(item) is None:
            _fail()
    return {"role": role, "backend_roles": list(backend), "and_backend_roles": list(and_backend)}


def map_roles(parsed, rules, catalog):
    """Resolve the OpenSearch roles granted to the principal by the mapping rules."""
    if parsed.get("stage") != "parse":
        return parsed
    if not isinstance(catalog, dict) or not 1 <= len(catalog) <= MAX_ROLES:
        _fail()
    for role, entry in catalog.items():
        if not isinstance(role, str) or BACKEND.match(role) is None:
            _fail()
        _mapping(entry, CATALOG_KEYS)
    if not isinstance(rules, list) or not 1 <= len(rules) <= MAX_RULES:
        _fail()
    backroles = set(parsed["backend_roles"])
    matched = []
    for raw in rules:
        rule = _rule(raw)
        if rule["role"] not in catalog:
            _fail()
        hits = ("*" in rule["backend_roles"]) or any(item in backroles for item in rule["backend_roles"])
        if not hits:
            continue
        if not all(item in backroles for item in rule["and_backend_roles"]):
            continue
        if rule["role"] not in matched:
            matched.append(rule["role"])
    if not matched:
        return _rejected("map", "no_matching_role", parsed["user"])
    return {
        "state": "mapped",
        "stage": "map",
        "stages": list(STAGES[:2]),
        "user": parsed["user"],
        "roles": matched,
        "permissions": [],
        "fields": [],
        "audit": [],
    }


def _matches(pattern, index):
    if "*" not in pattern:
        return pattern == index
    parts = pattern.split("*")
    if not index.startswith(parts[0]):
        return False
    cursor = len(parts[0])
    for part in parts[1:-1]:
        found = index.find(part, cursor)
        if found < 0:
            return False
        cursor = found + len(part)
    tail = parts[-1]
    if not tail:
        return True
    return len(index) >= cursor + len(tail) and index.endswith(tail)


def _index_rule(value):
    _mapping(value, INDEX_KEYS)
    pattern = value["pattern"]
    if not isinstance(pattern, str) or PATTERN.match(pattern) is None:
        _fail()
    permissions = value["permissions"]
    if not isinstance(permissions, list) or not 1 <= len(permissions) <= len(PERMISSIONS):
        _fail()
    if len(set(permissions)) != len(permissions):
        _fail()
    for item in permissions:
        if item not in PERMISSIONS:
            _fail()
    dls = value["dls"]
    if not isinstance(dls, list) or len(dls) > MAX_DLS:
        _fail()
    for term in dls:
        _mapping(term, TERM_KEYS)
        if not isinstance(term["field"], str) or FIELD.match(term["field"]) is None:
            _fail()
        if not isinstance(term["value"], str) or len(term["value"]) > 64:
            _fail()
    fls = value["fls"]
    if not isinstance(fls, list) or len(fls) > MAX_FLS:
        _fail()
    for field in fls:
        if not isinstance(field, str) or (field != "*" and FIELD.match(field) is None):
            _fail()
    return {
        "pattern": pattern,
        "permissions": list(permissions),
        "dls": [dict(term) for term in dls],
        "fls": list(fls),
    }


def resolve(mapped, catalog, index):
    """Collect the index level permissions, the DLS terms and the FLS set."""
    if mapped.get("stage") != "map":
        return mapped
    if not isinstance(index, str) or NAME.match(index) is None:
        _fail()
    collected = []
    dls = []
    fls = None
    for role in mapped["roles"]:
        entry = catalog[role]
        cluster = entry["cluster"]
        if not isinstance(cluster, list) or len(cluster) > len(PERMISSIONS):
            _fail()
        for item in cluster:
            if item not in PERMISSIONS:
                _fail()
        rules = entry["index"]
        if not isinstance(rules, list) or not 1 <= len(rules) <= MAX_RULES_PER_RULE:
            _fail()
        for raw in rules:
            rule = _index_rule(raw)
            if not _matches(rule["pattern"], index):
                continue
            for permission in rule["permissions"]:
                if permission not in collected:
                    collected.append(permission)
            for term in rule["dls"]:
                if term not in dls:
                    dls.append(term)
            for field in rule["fls"]:
                if fls is None:
                    fls = []
                if field not in fls:
                    fls.append(field)
    closure = []
    for permission in collected:
        closure.append(permission)
        for implied in PERMISSIONS:
            if implied in IMPLIED.get(permission, ()) and implied not in closure:
                closure.append(implied)
    if "read" not in closure:
        return _rejected("resolve", "no_read_permission", mapped["user"], mapped["roles"])
    return {
        "state": "resolved",
        "stage": "resolve",
        "stages": list(STAGES[:3]),
        "user": mapped["user"],
        "roles": mapped["roles"],
        "index": index,
        "permissions": sorted(closure),
        "dls": dls,
        "fls": fls,
        "fields": [],
        "audit": [],
    }


def filter_result(resolved, request):
    """Apply the document filter and the field level security."""
    if resolved.get("stage") != "resolve":
        return resolved
    _mapping(request, ("fields", "doc"))
    fields = request["fields"]
    doc = request["doc"]
    if not isinstance(fields, list) or len(fields) > MAX_FIELDS:
        _fail()
    if len(set(fields)) != len(fields):
        _fail()
    for field in fields:
        if not isinstance(field, str) or FIELD.match(field) is None:
            _fail()
    if not isinstance(doc, dict) or len(doc) > MAX_FIELDS:
        _fail()
    for key, value in doc.items():
        if not isinstance(key, str) or FIELD.match(key) is None:
            _fail()
        if not isinstance(value, str) or len(value) > 64:
            _fail()
    for term in resolved["dls"]:
        if term["field"] not in doc or doc[term["field"]] != term["value"]:
            return _rejected("filter", "denied_by_dls", resolved["user"], resolved["roles"])
    allowed = resolved["fls"]
    if allowed is not None and "*" not in allowed:
        for field in fields:
            if field not in allowed:
                return _rejected("filter", "field_not_allowed", resolved["user"], resolved["roles"])
    return {
        "state": "allowed",
        "stage": "filter",
        "stages": list(STAGES[:4]),
        "user": resolved["user"],
        "roles": resolved["roles"],
        "index": resolved["index"],
        "permissions": resolved["permissions"],
        "fields": list(fields),
        "audit": [],
    }


def audit(allowed):
    """Emit the audit record for an allowed read."""
    if allowed.get("state") != "allowed":
        return allowed
    state = dict(allowed)
    state["stage"] = "audit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "user": allowed["user"],
            "roles": sorted(allowed["roles"]),
            "index": allowed["index"],
            "fields": sorted(allowed["fields"]),
            "permissions": sorted(allowed["permissions"]),
        }
    ]
    return state


def run_access(bundle):
    """Drive parse, map, resolve, filter and audit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_user(bundle["user"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_user")
    try:
        mapped = map_roles(parsed, bundle["mapping"], bundle["catalog"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("map", "malformed_mapping", parsed["user"])
    if mapped.get("state") != "mapped":
        return mapped
    try:
        resolved = resolve(mapped, bundle["catalog"], bundle["index"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("resolve", "malformed_catalog", parsed["user"], mapped["roles"])
    if resolved.get("state") != "resolved":
        return resolved
    try:
        allowed = filter_result(resolved, {"fields": bundle["fields"], "doc": bundle["doc"]})
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("filter", "malformed_request", parsed["user"], mapped["roles"])
    if allowed.get("state") != "allowed":
        return allowed
    return audit(allowed)