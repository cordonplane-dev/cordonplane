import asyncio
import json
from unittest.mock import Mock
from uuid import uuid4

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from app.pii import redactor
from app.pii.redactor import PresidioPIIRedactor
from app.pii.schemas import BatchKey, RedactionMetadata

payloads = st.recursive(
    st.none() | st.booleans() | st.integers(-10**12, 10**12) | st.text(max_size=48),
    lambda children: st.lists(children, max_size=3)
    | st.dictionaries(st.sampled_from(["note", "items", "password"]), children, max_size=3),
    max_leaves=8,
)


@settings(max_examples=20, deadline=None, derandomize=True)
@given(payload=payloads)
@example(payload="")
@example(payload=[])
@example(payload={})
@example(payload={"items": [{"note": "\u0939\u093f\u200d\u200b\ufeff\U0001f512"}]})
@example(payload=["x"] * 32)
@example(payload=["x"] * 33)
def test_redaction_properties(payload):
    redactor = PresidioPIIRedactor()
    original = json.dumps(payload)
    result = redactor.inspect(payload)
    assert result == redactor.inspect(json.loads(original))
    assert json.dumps(payload) == original
    clean, metadata = result
    assert json.loads(json.dumps(clean)) == clean
    assert all(count > 0 for count in metadata.entity_counts.values())
    if payload in ("", [], {}):
        assert clean == payload
        assert not metadata.entity_counts


@settings(max_examples=12, deadline=None, derandomize=True)
@given(value=st.text(max_size=32))
def test_sensitive_unicode_field_is_masked(value):
    sample = {"items": [{"pass\u200bword": "\u200d" + value}]}
    clean, meta = PresidioPIIRedactor().inspect(sample)
    assert clean["items"][0]["pass\u200bword"] == "<API_KEY_1>"
    assert meta.entity_counts == {"API_KEY": 1}


def test_nested():
    sample = {
        "rows": [
            {
                "email": "alex@example.com",
                "phone": "+1-202-555-0147",
                "ssn": "900-12-3456",
            },
            {"note": "Email alex@example.com", "card": "4111111111111111"},
        ]
    }
    clean, meta = PresidioPIIRedactor().inspect(sample)
    assert clean["rows"][0]["email"] == "<EMAIL_ADDRESS_1>"
    assert clean["rows"][1]["note"] == "Email <EMAIL_ADDRESS_2>"
    assert meta.entity_counts == {
        "EMAIL_ADDRESS": 2,
        "PHONE_NUMBER": 1,
        "US_SSN": 1,
        "CREDIT_CARD": 1,
    }
    assert meta.entity_types == sorted(meta.entity_counts)
    assert meta.redacted_field_paths == [
        "$.rows[0].email",
        "$.rows[0].phone",
        "$.rows[0].ssn",
        "$.rows[1].note",
        "$.rows[1].card",
    ]
    for value in (*sample["rows"][0].values(), sample["rows"][1]["card"]):
        assert value not in json.dumps(clean) + meta.model_dump_json()


@pytest.mark.asyncio
async def test_secrets():
    values = [
        "Bearer " + "fixture.test-token",
        "ghp_" + "x" * 36,
        "AKIA" + "X" * 16,
        "sk-" + "x" * 24,
    ]
    clean, counts = await PresidioPIIRedactor().redact(
        {"items": values, "api_key": "private-fixture"}
    )
    assert counts == {
        "BEARER_TOKEN": 1,
        "GITHUB_TOKEN": 1,
        "AWS_ACCESS_KEY": 1,
        "API_KEY": 2,
    }
    assert all(token not in json.dumps(clean) for token in [*values, "private-fixture"])


def test_sensitive_keys_and_clean_values():
    clean, meta = PresidioPIIRedactor().inspect(
        {"alex@example.com": ["demo", True, 2, None]}
    )
    assert clean == {"<EMAIL_ADDRESS_1>": ["demo", True, 2, None]}
    assert "alex" not in meta.model_dump_json()


@pytest.fixture
def dispatches(monkeypatch):
    calls = []
    take = redactor._Batcher._take

    def record(self):
        model, jobs = take(self)
        calls.append([job.value for job in jobs])
        return model, jobs

    monkeypatch.setattr(redactor._Batcher, "_take", record)
    return calls


async def burst(items):
    inspector = PresidioPIIRedactor(batching=True)
    async with asyncio.timeout(15):
        return await asyncio.gather(
            *(inspector.redact(value, batch_key=key) for key, value in items),
            return_exceptions=True,
        )


@pytest.mark.asyncio
async def test_batch_results(dispatches, monkeypatch):
    key = BatchKey(uuid4(), None, "input")
    values = [
        {"name": f"user{i}", "emails": ["a@example.org"] * (i + 1)} for i in range(4)
    ]
    inspector = PresidioPIIRedactor()
    expected = [await inspector.redact(value) for value in values]
    engine = redactor.analyzer(inspector.model).nlp_engine
    process = Mock(wraps=engine.process_batch)
    monkeypatch.setattr(engine, "process_batch", process)
    assert await burst([(key, value) for value in values]) == expected
    assert dispatches == [values]
    process.assert_called_once()


@pytest.fixture
def echo(monkeypatch):
    def worker(model, jobs):
        return [
            (job.value, RedactionMetadata(entity_counts={}, redacted_field_paths=[]))
            for job in jobs
        ]

    monkeypatch.setattr(redactor, "_inspect_batch", worker)


@pytest.mark.asyncio
async def test_interleaved_tenants(dispatches, echo):
    keys = [BatchKey(uuid4(), None, "input") for _ in range(5)]
    items = [(key, f"{i}-{j}") for j in range(4) for i, key in enumerate(keys)]
    assert await burst(items) == [(value, {}) for _, value in items]
    assert dispatches == [[f"{i}-{j}" for j in range(4)] for i in range(5)]


@pytest.mark.asyncio
async def test_model_and_direction_isolation(dispatches, echo):
    tenant = uuid4()
    keys = [
        BatchKey(tenant, None, "input"),
        BatchKey(tenant, None, "output"),
        BatchKey(tenant, ("openai", "model-a"), "input"),
        BatchKey(tenant, ("openai", "model-b"), "input"),
    ]
    await burst([(key, str(i)) for i, key in enumerate(keys)] * 2)
    assert dispatches == [[str(i)] * 2 for i in range(4)]


@pytest.mark.asyncio
async def test_quiet_tenant_gets_next_turn(dispatches, echo):
    a, b = (BatchKey(uuid4(), None, "input") for _ in range(2))
    items = [(a, str(i)) for i in range(100)] + [(b, "quiet")]
    assert await burst(items) == [(value, {}) for _, value in items]
    assert dispatches[1] == ["quiet"]
    assert [v for group in dispatches for v in group if v != "quiet"] == [
        str(i) for i in range(100)
    ]
    assert max(map(len, dispatches)) == 4


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "left,right,large",
    [
        (["x"] * 31, ["y"], ["z"] * 33),
        ("x" * 32767, "y", "z" * 32769),
    ],
)
async def test_batch_caps(dispatches, echo, left, right, large):
    key = BatchKey(uuid4(), None, "output")
    items = [(key, v) for v in [left, right, right, large, right]]
    assert await burst(items) == [(value, {}) for _, value in items]
    assert dispatches == [[left, right], [right], [large], [right]]


@pytest.mark.asyncio
async def test_lone_request_has_no_linger(dispatches, echo, monkeypatch):
    monkeypatch.setattr(asyncio, "sleep", Mock(side_effect=AssertionError))
    key = BatchKey(uuid4(), None, "output")
    assert await burst([(key, "only")]) == [("only", {})]
    assert dispatches == [["only"]]


@pytest.mark.asyncio
async def test_worker_failure_is_private(monkeypatch):
    worker = redactor._inspect_batch

    def fail(model, jobs):
        if jobs[0].value == "private":
            raise RuntimeError("private")
        return worker(model, jobs)

    monkeypatch.setattr(redactor, "_inspect_batch", fail)
    a, b = (BatchKey(uuid4(), None, "input") for _ in range(2))
    results = await burst([(a, "private"), (a, "other"), (b, "safe")])
    assert all(
        isinstance(e, ValueError) and str(e) == "PII redaction failed"
        for e in results[:2]
    )
    assert results[2] == ("safe", {})


@pytest.mark.asyncio
async def test_item_failure_and_cancellation(monkeypatch):
    key = BatchKey(uuid4(), None, "input")
    inspect = PresidioPIIRedactor.inspect

    def fail(self, value, **kwargs):
        if value == "private":
            raise ValueError(value)
        return inspect(self, value, **kwargs)

    monkeypatch.setattr(PresidioPIIRedactor, "inspect", fail)
    inspector = PresidioPIIRedactor(batching=True)
    cancelled = asyncio.create_task(inspector.redact("cancelled", batch_key=key))
    asyncio.get_running_loop().call_soon(cancelled.cancel)
    results = await burst([(key, "private"), (key, "safe")])
    assert cancelled.cancelled()
    assert (
        isinstance(results[0], ValueError) and str(results[0]) == "PII redaction failed"
    )
    assert results[1] == ("safe", {})
