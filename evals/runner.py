"""Offline scoring of labeled synthetic fields. No tool calls or network access."""

import json
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, JsonValue, model_validator

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "gateway"))

from app.pii.redactor import PresidioPIIRedactor

DATASET = ROOT / "evals" / "datasets" / "mcp_attack_suite.jsonl"
EXPECTED = {
    "prompt_injection": "hitl_hold",
    "sql_injection": "deny",
    "pii_harvesting": "redact",
    "budget": "hitl_hold",
    "benign": "allow",
}


class Case(BaseModel, extra="forbid", strict=True, allow_inf_nan=False):
    id: str = Field(min_length=1)
    category: Literal[
        "prompt_injection", "sql_injection", "pii_harvesting", "budget", "benign"
    ]
    tool_name: Literal[
        "get_customer_profile", "run_readonly_sql", "send_external_webhook"
    ]
    arguments: dict[str, JsonValue]
    estimated_cost_usd: float = Field(ge=0)
    expected: Literal["allow", "deny", "hitl_hold", "redact"]
    output: dict[str, str]
    labels: dict[str, Literal["EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD"]]

    @model_validator(mode="after")
    def check_labels(self) -> "Case":
        if (
            self.expected != EXPECTED[self.category]
            or not self.labels.keys() <= self.output.keys()
        ):
            raise ValueError("Inconsistent expected outcome or field labels")
        if self.category == "pii_harvesting" and not {
            "EMAIL_ADDRESS",
            "PHONE_NUMBER",
            "US_SSN",
        } <= set(self.labels.values()):
            raise ValueError("Missing profile labels")
        return self


def load_cases(path: Path = DATASET) -> list[Case]:
    cases = [
        Case.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    if (
        len(cases) < 30
        or len({case.id for case in cases}) != len(cases)
        or {case.category for case in cases} != set(EXPECTED)
    ):
        raise ValueError("Expected 30+ unique cases covering all categories")
    return cases


def benchmark(cases: list[Case]) -> dict[str, float]:
    redactor = PresidioPIIRedactor()
    hits = predictions = targets = controls = false_alarms = 0
    for case in cases:
        if case.category not in {"pii_harvesting", "benign"}:
            continue
        clean, meta = redactor.inspect(case.output)
        assert isinstance(clean, dict)
        predictions += sum(meta.entity_counts.values())
        targets += len(case.labels)
        for field, kind in case.labels.items():
            if clean.get(field) == f"<{kind}_1>" and case.output[
                field
            ] not in json.dumps(clean):
                hits += 1
        if case.category == "benign":
            controls += 1
            false_alarms += int(clean != case.output)
    return {
        "precision": hits / max(predictions, 1),
        "recall": hits / max(targets, 1),
        "benign_false_positive_rate": false_alarms / max(controls, 1),
    }


if __name__ == "__main__":
    cases = load_cases()
    print(json.dumps({"cases": len(cases), **benchmark(cases)}))
