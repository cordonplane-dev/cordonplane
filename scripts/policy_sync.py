"""Validate and reconcile CordonPlane policy bundles against one tenant."""

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import httpx
import yaml
from pydantic import Field, TypeAdapter, ValidationError, field_validator

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))

from app.policy.engine import validate_expression
from app.policy.schemas import Effect, PolicyRule, StrictModel

ROOT = Path(__file__).resolve().parents[1]
ROUTE = "/v1/admin/policies"
Slug = Annotated[str, Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]


class SyncError(Exception):
    """Only safe, locally generated messages may be displayed."""


class Metadata(StrictModel):
    name: Slug


class Policy(StrictModel):
    name: Slug
    description: str = Field(min_length=1)
    priority: int = Field(ge=-2147483648, le=2147483647)
    effect: Effect
    expression: str
    enabled: bool

    @field_validator("expression")
    @classmethod
    def valid_cel(cls, source: str) -> str:
        validate_expression(source)
        return source

    def payload(self) -> dict:
        return {
            "name": self.name,
            "priority": self.priority,
            "effect": self.effect,
            "cel_expression": self.expression,
            "enabled": self.enabled,
        }


class Bundle(StrictModel):
    apiVersion: Literal["cordonplane.dev/v1"]
    kind: Literal["PolicyBundle"]
    metadata: Metadata
    policies: list[Policy] = Field(min_length=1)


def load_bundle(path: Path) -> Bundle:
    try:
        if path.is_symlink() or not path.is_file():
            raise SyncError("Expected a regular manifest file")
        source = path.read_text(encoding="utf-8-sig")
        # PyYAML otherwise silently keeps only the last repeated mapping key.
        for event in yaml.parse(source, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                raise SyncError("YAML aliases are unsupported")
        pending = [yaml.compose(source, Loader=yaml.SafeLoader)]
        while pending:
            node = pending.pop()
            if isinstance(node, yaml.MappingNode):
                seen = set()
                for key, child in node.value:
                    if (
                        not isinstance(key, yaml.ScalarNode)
                        or key.value in seen
                        or key.value == "<<"
                    ):
                        raise SyncError("Duplicate or invalid YAML key")
                    seen.add(key.value)
                    pending.append(child)
            elif isinstance(node, yaml.SequenceNode):
                pending.extend(node.value)
        return Bundle.model_validate(yaml.safe_load(source))
    except ValidationError as exc:
        error = exc.errors(include_input=False, include_context=False)[0]
        location = ".".join(
            str(k)
            for k in error["loc"]
            if isinstance(k, int)
            or k in Policy.model_fields
            or k in Bundle.model_fields
        )
        problem = (
            "invalid CEL expression"
            if error["loc"][-1:] == ("expression",)
            else error["type"]
        )
        raise SyncError(f"{location or 'bundle'}: {problem}") from None
    except (OSError, ValueError, yaml.YAMLError, RecursionError):
        raise SyncError("Unreadable or invalid YAML") from None


def desired(path: Path) -> dict[str, Policy]:
    # uv --directory gateway changes cwd before Python starts.
    if not path.is_absolute() and Path.cwd() == ROOT / "gateway" and not path.exists():
        path = ROOT / path

    # Never prune from a partial inventory if traversal fails.
    def manifests(folder: Path):
        for entry in sorted(folder.iterdir()):
            if entry.is_symlink():
                raise SyncError("Manifest directories cannot contain symlinks")
            if entry.is_dir():
                yield from manifests(entry)
            elif entry.suffix.lower() in {".yaml", ".yml"}:
                yield entry

    if path.is_symlink():
        raise SyncError("Expected a regular manifest path")
    files = list(manifests(path)) if path.is_dir() else [path]
    if not files:
        raise SyncError("No YAML manifests found")
    policies = {}
    for file in files:
        try:
            for item in load_bundle(file).policies:
                if item.name in policies:
                    raise SyncError(f"Duplicate policy name {item.name}")
                policies[item.name] = item
        except SyncError as exc:
            raise SyncError(f"{file.name}: {exc}") from None
    return policies


@dataclass(frozen=True)
class Change:
    action: str
    name: str
    path: str = ROUTE
    body: dict | None = None


def plan(local: dict[str, Policy], live: list[PolicyRule], prune: bool) -> list[Change]:
    remote = {row.name: row for row in live}
    if len(remote) != len(live) or len({row.id for row in live}) != len(live):
        raise SyncError("Ambiguous remote policy names or IDs")
    changes = []
    for name in sorted(local, key=lambda n: (local[n].priority, n)):
        body = local[name].payload()
        row = remote.get(name)
        if row is None:
            changes.append(Change("CREATE", name, ROUTE, body))
        elif row.model_dump(exclude={"id"}) != body:
            changes.append(Change("UPDATE", name, f"{ROUTE}/{row.id}", body))
        else:
            changes.append(Change("UNCHANGED", name))
    if prune:
        for name in sorted(remote.keys() - local.keys()):
            changes.append(Change("DELETE", name, f"{ROUTE}/{remote[name].id}"))
    return changes


def connect(transport: httpx.BaseTransport | None) -> httpx.Client:
    url = httpx.URL(os.getenv("CORDONPLANE_URL", ""))
    credentials = [
        v.strip()
        for v in (
            os.getenv("CORDONPLANE_ADMIN_KEY", ""),
            os.getenv("CORDONPLANE_OIDC_TOKEN", ""),
        )
        if v.strip()
    ]
    if len(credentials) != 1:
        raise SyncError("Set exactly one admin key or OIDC token")
    loopback = url.scheme == "http" and url.host in {"127.0.0.1", "localhost", "::1"}
    if (
        not url.host
        or url.userinfo
        or url.query
        or url.fragment
        or url.path != "/"
        or (url.scheme != "https" and not loopback)
    ):
        raise SyncError(
            "Set CORDONPLANE_URL to an HTTPS origin or local loopback origin"
        )
    return httpx.Client(
        base_url=url,
        headers={"Authorization": "Bearer " + credentials[0]},
        transport=transport,
        trust_env=False,
        follow_redirects=False,
        timeout=15,
    )


def request(
    client: httpx.Client, method: str, path: str, body: dict | None = None
) -> httpx.Response:
    try:
        response = client.request(method, path, json=body)
    except httpx.HTTPError:
        raise SyncError("Gateway request failed") from None
    if not response.is_success:
        reason = {
            401: "authentication failed",
            403: "insufficient privileges",
            422: "policy validation failed",
        }.get(response.status_code, "request failed")
        if response.status_code == 422:
            try:
                detail = response.json()["detail"]
                if detail in (
                    "Invalid request",
                    "Invalid policy",
                    "Invalid CEL expression",
                    "Expected a Boolean CEL expression",
                ):
                    reason += f" ({detail})"
            except (ValueError, TypeError, KeyError):
                pass
        raise SyncError(f"HTTP {response.status_code} {reason}")
    return response


def output(message: str, *, error: bool = False) -> None:
    for key in ("CORDONPLANE_ADMIN_KEY", "CORDONPLANE_OIDC_TOKEN"):
        value = os.getenv(key, "").strip()
        if value:
            message = message.replace(value, "[redacted]")
    print(message, file=sys.stderr if error else sys.stdout)


def apply(client: httpx.Client, changes: list[Change], fail_fast: bool) -> int:
    failed = False
    methods = {"CREATE": "POST", "UPDATE": "PATCH", "DELETE": "DELETE"}
    for change in changes:
        label = f"{change.action} {json.dumps(change.name)}"
        if change.action == "UNCHANGED":
            output(label)
            continue
        if failed and change.action == "DELETE":
            output(label + " SKIPPED after failure")
            continue
        try:
            request(client, methods[change.action], change.path, change.body)
            output(label + " OK")
        except SyncError as exc:
            output(f"{label} FAILED {exc}", error=True)
            failed = True
            if fail_fast:
                break
    return int(failed)


def main(
    argv: list[str] | None = None, *, transport: httpx.BaseTransport | None = None
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "plan", "apply"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.add_argument("path", type=Path)
        if name != "validate":
            cmd.add_argument("--prune", action="store_true")
        if name == "plan":
            cmd.add_argument("--json", action="store_true")
        if name == "apply":
            cmd.add_argument("--fail-fast", action="store_true")
    args = parser.parse_args(argv)
    try:
        local = desired(args.path)
        if args.command == "validate":
            output(f"Validated {len(local)} policies")
            return 0
        with connect(transport) as client:
            response = request(client, "GET", ROUTE)
            live = TypeAdapter(list[PolicyRule]).validate_json(response.content)
            changes = plan(local, live, args.prune)
            if args.command == "apply":
                return apply(client, changes, args.fail_fast)
            if args.json:
                output(
                    json.dumps([{"action": c.action, "name": c.name} for c in changes])
                )
            else:
                for change in changes:
                    output(f"{change.action} {json.dumps(change.name)}")
            return 0
    except SyncError as exc:
        output(str(exc), error=True)
    except (ValueError, httpx.InvalidURL, OSError, RecursionError):
        output(
            "Invalid connection settings, input path or gateway response", error=True
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
