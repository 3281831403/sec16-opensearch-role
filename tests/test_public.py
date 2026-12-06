"""Public acceptance tests for the OpenSearch role mapping and DLS exercise."""

from __future__ import annotations

import pytest

from osrole import (
    STAGES,
    audit,
    filter_result,
    map_roles,
    parse_user,
    profile,
    resolve,
    run_access,
)

USER = {"name": "alice", "backend_roles": ["staff", "ops"], "attributes": {"team": "core"}}
CATALOG = {
    "reader": {
        "cluster": ["read"],
        "index": [{"pattern": "logs-*", "permissions": ["read"], "dls": [], "fls": ["msg", "level"]}],
    },
    "writer": {
        "cluster": [],
        "index": [{"pattern": "logs-*", "permissions": ["write"], "dls": [], "fls": []}],
    },
    "tenant": {
        "cluster": [],
        "index": [
            {
                "pattern": "*",
                "permissions": ["read"],
                "dls": [{"field": "tenant", "value": "acme"}, {"field": "level", "value": "info"}],
                "fls": ["msg", "tenant", "level"],
            }
        ],
    },
    "root": {
        "cluster": ["all"],
        "index": [{"pattern": "*", "permissions": ["all"], "dls": [], "fls": ["*"]}],
    },
}


def bundle(**changes):
    base = {
        "user": dict(USER, backend_roles=list(USER["backend_roles"])),
        "mapping": [{"role": "reader", "backend_roles": ["staff"], "and_backend_roles": []}],
        "catalog": {name: dict(entry) for name, entry in CATALOG.items()},
        "index": "logs-2026.11",
        "fields": ["msg", "level"],
        "doc": {"msg": "hello", "level": "info"},
    }
    base.update(changes)
    return base


def test_profile_and_principal_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["permissions"] == ["all", "read", "write", "delete", "manage"]
    assert front["max_roles"] == 16 and front["max_fields"] == 32

    user = parse_user(USER)
    assert user["stage"] == "parse" and user["user"] == "alice"
    assert user["backend_roles"] == ["staff", "ops"] and user["attributes"] == {"team": "core"}

    with pytest.raises(ValueError):
        parse_user(dict(USER, name="Alice"))
    with pytest.raises(ValueError):
        parse_user(dict(USER, backend_roles=["staff", "staff"]))
    with pytest.raises(ValueError):
        map_roles(parse_user(USER), [{"role": "ghost", "backend_roles": ["staff"], "and_backend_roles": []}], CATALOG)


def test_mapping_wildcard_and_all_of_backend_roles():
    user = parse_user(USER)
    wild = map_roles(user, [{"role": "reader", "backend_roles": ["*"], "and_backend_roles": []}], CATALOG)
    assert wild["state"] == "mapped" and wild["roles"] == ["reader"]

    anonymous = parse_user({"name": "bob", "backend_roles": [], "attributes": {}})
    assert map_roles(anonymous, [{"role": "reader", "backend_roles": ["*"], "and_backend_roles": []}], CATALOG)[
        "state"
    ] == "mapped"

    strict = map_roles(user, [{"role": "reader", "backend_roles": ["staff"], "and_backend_roles": ["staff", "admin"]}], CATALOG)
    assert strict["reason"] == "no_matching_role"
    assert strict["stages"] == list(STAGES[:2])

    loose = map_roles(user, [{"role": "reader", "backend_roles": ["staff"], "and_backend_roles": ["staff"]}], CATALOG)
    assert loose["state"] == "mapped" and loose["roles"] == ["reader"]


def test_resolution_requires_read_permission():
    user = parse_user(USER)
    write_only = map_roles(user, [{"role": "writer", "backend_roles": ["staff"], "and_backend_roles": []}], CATALOG)
    denied = resolve(write_only, CATALOG, "logs-2026.11")
    assert denied["stage"] == "resolve" and denied["reason"] == "no_read_permission"
    assert denied["stages"] == list(STAGES[:3]) and denied["audit"] == []

    root = map_roles(user, [{"role": "root", "backend_roles": ["staff"], "and_backend_roles": []}], CATALOG)
    resolved = resolve(root, CATALOG, "logs-2026.11")
    assert resolved["state"] == "resolved"
    assert "read" in resolved["permissions"] and "write" in resolved["permissions"]
    assert resolved["permissions"] == sorted(resolved["permissions"])


def test_document_filter_and_field_security():
    user = parse_user(USER)
    tenant = map_roles(user, [{"role": "tenant", "backend_roles": ["staff"], "and_backend_roles": []}], CATALOG)
    resolved = resolve(tenant, CATALOG, "logs-2026.11")
    assert resolved["dls"] == [
        {"field": "tenant", "value": "acme"},
        {"field": "level", "value": "info"},
    ]

    ok = filter_result(resolved, {"fields": ["msg", "level"], "doc": {"tenant": "acme", "level": "info"}})
    assert ok["state"] == "allowed" and ok["stage"] == "filter"

    second = filter_result(resolved, {"fields": ["msg"], "doc": {"tenant": "acme", "level": "warn"}})
    assert second["reason"] == "denied_by_dls"

    missing = filter_result(resolved, {"fields": ["msg"], "doc": {"tenant": "acme"}})
    assert missing["reason"] == "denied_by_dls"

    hidden = filter_result(resolved, {"fields": ["msg", "secret"], "doc": {"tenant": "acme", "level": "info"}})
    assert hidden["reason"] == "field_not_allowed"
    assert hidden["stages"] == list(STAGES[:4])


def test_multi_rule_union_audit_and_stages():
    out = run_access(bundle())
    assert out["state"] == "allowed" and out["stage"] == "audit"
    assert out["stages"] == list(STAGES)
    assert out["audit"][0]["roles"] == ["reader"]
    assert out["audit"][0]["fields"] == ["level", "msg"]
    assert out["audit"][0]["index"] == "logs-2026.11"

    twice = run_access(
        bundle(
            mapping=[
                {"role": "reader", "backend_roles": ["staff"], "and_backend_roles": []},
                {"role": "reader", "backend_roles": ["staff"], "and_backend_roles": []},
            ]
        )
    )
    assert twice["roles"] == ["reader"] and twice["audit"][0]["roles"] == ["reader"]

    unresolved = run_access(bundle(index="metrics-1"))
    assert unresolved["stage"] == "resolve" and unresolved["reason"] == "no_read_permission"
    assert unresolved["audit"] == []

    fabricated = audit(
        {
            "state": "allowed",
            "stage": "filter",
            "stages": list(STAGES[:4]),
            "user": "alice",
            "roles": ["reader"],
            "index": "logs-1",
            "permissions": ["read"],
            "fields": ["msg", "level"],
            "audit": [],
        }
    )
    assert fabricated["audit"][0]["fields"] == ["level", "msg"]