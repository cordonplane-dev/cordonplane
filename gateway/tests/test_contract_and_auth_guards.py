"""Keep the checked-in contract, effective FastAPI routes and auth boundary aligned."""

import re
import tomllib
from pathlib import Path
from uuid import UUID

import httpx
import pytest
import yaml

from app.main import app

CONTRACT = Path(__file__).resolve().parents[2] / "docs/contracts/gateway-v1.yaml"
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def operations(schema):
    return {
        (path, method.upper())
        for path, item in schema["paths"].items()
        for method in METHODS.intersection(item)
    }


def registered():
    # FastAPI can keep included routers lazy. Use their effective, prefixed
    # paths so include_in_schema=False can't hide a gateway operation.
    for route in app.routes:
        contexts = getattr(route, "effective_route_contexts", None)
        for entry in contexts() if contexts else [route]:
            path = getattr(entry, "path_format", None) or entry.path
            if path.startswith("/v1/"):
                for method in getattr(entry, "original_route", entry).methods:
                    yield path, method


def test_contract_metadata():
    spec = yaml.safe_load(CONTRACT.read_text(encoding="utf-8"))
    project = Path(__file__).resolve().parents[1] / "pyproject.toml"
    version = tomllib.loads(project.read_text(encoding="utf-8"))["project"]["version"]
    generated = app.openapi()
    assert generated["info"]["version"] == spec["info"]["version"] == version
    assert generated["info"]["title"] == spec["info"]["title"]


def test_contract():
    source = CONTRACT.read_text(encoding="utf-8")
    spec = yaml.safe_load(source)
    assert spec["openapi"].startswith("3.1.")
    assert not re.search(
        r"(?i)localhost|127\.0\.0\.1|\[::1\]|://[^/\s]+:[^/\s]+@|bearer\s+\S{8,}|replace_with_|your[_-](?:api[_-]?)?key",
        source,
    )
    generated = app.openapi()
    live = operations(generated)
    assert operations(spec) == live
    for path, method in sorted(live):
        expected = spec["paths"][path][method.lower()]["responses"]
        actual = generated["paths"][path][method.lower()]["responses"]
        assert set(actual) == set(expected), f"{method} {path}"
    assert set(registered()) == {op for op in live if op[0].startswith("/v1/")}


@pytest.mark.asyncio
@pytest.mark.parametrize(("path", "method"), sorted(registered()))
async def test_v1_requires_authentication(path, method):
    url = re.sub(r"\{[^}]+\}", str(UUID(int=1)), path)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://gateway"
    ) as api:
        response = await api.request(method, url)
    assert response.status_code in {401, 403}
