import json
from pathlib import Path
from uuid import UUID

import httpx
import pytest
import yaml
from evals.offline_gateway import ADMIN, INVOKE, USER, invocation, offline_gateway
from scripts import policy_sync as sync

STARTER = Path(__file__).resolve().parents[2] / "examples/policies/starter-bundle.yaml"
PATH = "/v1/admin/policies"


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    monkeypatch.setenv("CORDONPLANE_URL", "https://gateway.invalid")
    monkeypatch.delenv("CORDONPLANE_ADMIN_KEY", raising=False)
    monkeypatch.delenv("CORDONPLANE_OIDC_TOKEN", raising=False)


def test_validate(tmp_path):
    assert sync.main(["validate", str(STARTER)]) == 0
    for filename in ("one.yaml", "two.yml"):
        (tmp_path / filename).write_bytes(STARTER.read_bytes())
    assert sync.main(["validate", str(tmp_path)]) != 0


@pytest.mark.parametrize(
    "update",
    [
        {"effect": "hold"},
        {"expression": "bad("},
        {"expression": "42"},
        {"priority": "10"},
        {"priority": True},
        {"enabled": "false"},
        {"unknown": 1},
        {"name": "allow-safe-read"},
    ],
)
def test_invalid_before_network(update, tmp_path, monkeypatch):
    monkeypatch.setenv("CORDONPLANE_ADMIN_KEY", "fixture-admin")
    bundle = yaml.safe_load(STARTER.read_text())
    bundle["policies"][0].update(update)
    file = tmp_path / "bad.yaml"
    file.write_text(yaml.safe_dump(bundle))
    transport = httpx.MockTransport(lambda _: pytest.fail("unexpected HTTP"))
    for command in ("validate", "plan", "apply"):
        assert sync.main([command, str(file)], transport=transport) != 0


def test_empty_and_duplicate_mapping(tmp_path):
    assert sync.main(["validate", str(tmp_path)]) != 0
    file = tmp_path / "bad.yml"
    for data in (
        "[",
        STARTER.read_text() + "\npolicies: []\n",
        STARTER.read_text() + "\nkind: PolicyBundle\n",
    ):
        file.write_text(data)
        assert sync.main(["validate", str(file)]) != 0


@pytest.fixture
def live():
    policies = list(sync.desired(STARTER).values())
    return [
        {**policies[1].payload(), "id": str(UUID(int=1)), "enabled": False},
        {**policies[2].payload(), "id": str(UUID(int=2))},
        {**policies[2].payload(), "id": str(UUID(int=3)), "name": "other"},
    ]


@pytest.mark.parametrize(
    "credential", ["CORDONPLANE_ADMIN_KEY", "CORDONPLANE_OIDC_TOKEN"]
)
def test_plan_and_apply(credential, live, monkeypatch, capsys):
    token = "synthetic-credential-value"
    monkeypatch.setenv(credential, token)
    methods = []

    def handler(req):
        assert req.headers["authorization"] == "Bearer " + token
        methods.append(req.method)
        if req.method == "GET":
            assert req.url.path == PATH
            return httpx.Response(200, json=live[::-1])
        if req.method == "DELETE":
            row = live.pop(2)
            assert row["name"] == "other" and req.url.path == PATH + "/" + row["id"]
            return httpx.Response(204)
        data = json.loads(req.content)
        assert set(data) == {"name", "priority", "effect", "cel_expression", "enabled"}
        if req.method == "POST":
            assert req.url.path == PATH
            live.append({**data, "id": str(UUID(int=4))})
            return httpx.Response(201, json=live[-1])
        assert req.method == "PATCH" and req.url.path == PATH + "/" + live[0]["id"]
        live[0].update(data)
        return httpx.Response(200, json=live[0])

    def run(cmd, *options):
        assert (
            sync.main(
                [cmd, str(STARTER), *options], transport=httpx.MockTransport(handler)
            )
            == 0
        )
        out, err = capsys.readouterr()
        assert token not in out + err
        return out

    expected = [
        {"action": "CREATE", "name": "deny-destructive-sql"},
        {"action": "UPDATE", "name": "allow-safe-read"},
        {"action": "UNCHANGED", "name": "review-external-webhook"},
    ]
    assert json.loads(run("plan", "--json")) == expected
    assert json.loads(run("plan", "--prune", "--json")) == expected + [
        {"action": "DELETE", "name": "other"}
    ]
    assert methods == ["GET", "GET"]
    methods.clear()
    run("apply", "--prune")
    assert methods == ["GET", "POST", "PATCH", "DELETE"]
    methods.clear()
    assert run("apply", "--prune").count("UNCHANGED") == 3
    assert methods == ["GET"]


@pytest.mark.parametrize(("code", "stop"), [(422, False), (403, True)])
def test_failure_no_prune_or_leaks(code, stop, live, monkeypatch, capsys):
    token = "fixture-never-echo"
    monkeypatch.setenv("CORDONPLANE_OIDC_TOKEN", token)
    methods = []

    def handler(req):
        methods.append(req.method)
        if req.method == "GET":
            return httpx.Response(200, json=live)
        return httpx.Response(code, json={"detail": token})

    args = ["apply", str(STARTER), "--prune"]
    if stop:
        args.append("--fail-fast")
    assert sync.main(args, transport=httpx.MockTransport(handler)) != 0
    assert methods == (["GET", "POST"] if stop else ["GET", "POST", "PATCH"])
    out, err = capsys.readouterr()
    assert token not in out + err and f"HTTP {code}" in err


def test_default_apply_keeps_extras_and_requires_full_prune_flag(
    live, monkeypatch, capsys
):
    token = "private-fixture-key"
    monkeypatch.setenv("CORDONPLANE_ADMIN_KEY", token)
    methods = []

    def handler(req):
        methods.append(req.method)
        if req.method == "GET":
            return httpx.Response(200, json=live)
        return httpx.Response(422, json={"detail": token})

    transport = httpx.MockTransport(handler)
    with pytest.raises(SystemExit):
        sync.main(["apply", str(STARTER), "--pr"], transport=transport)
    assert methods == []
    assert sync.main(["apply", str(STARTER)], transport=transport) == 1
    assert methods == ["GET", "POST", "PATCH"]
    out, err = capsys.readouterr()
    assert token not in out + err
    live[0]["enabled"] = True
    live.append(
        {
            **sync.desired(STARTER)["deny-destructive-sql"].payload(),
            "id": str(UUID(int=4)),
        }
    )
    methods.clear()
    assert sync.main(["apply", str(STARTER)], transport=transport) == 0
    assert methods == ["GET"]


def test_ambiguous_remote_stops_apply(live, monkeypatch):
    monkeypatch.setenv("CORDONPLANE_ADMIN_KEY", "fixture-admin")

    def handler(req):
        assert req.method == "GET"
        return httpx.Response(200, json=[*live, {**live[0], "id": str(UUID(int=5))}])

    assert (
        sync.main(
            ["apply", str(STARTER), "--prune"], transport=httpx.MockTransport(handler)
        )
        != 0
    )


@pytest.mark.asyncio
async def test_starter_gateway_behavior():
    async with offline_gateway() as (api, _, _):
        for policy in sync.desired(STARTER).values():
            result = await api.post(PATH, json=policy.payload(), headers=ADMIN)
            assert result.status_code == 201
        for tool, args, status in [
            ("run_readonly_sql", {"query": "SELECT * FROM customers"}, 200),
            ("run_readonly_sql", {"query": "DROP TABLE customers"}, 403),
            (
                "send_external_webhook",
                {"url": "https://example.invalid/hook", "payload": {"demo": True}},
                202,
            ),
        ]:
            response = await api.post(INVOKE, json=invocation(tool, args), headers=USER)
            assert response.status_code == status
