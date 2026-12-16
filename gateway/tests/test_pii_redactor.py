import json

import pytest

from app.pii.redactor import PresidioPIIRedactor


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
