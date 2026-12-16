import runpy
from pathlib import Path

import pytest
from pydantic import ValidationError


def test_attack_suite():
    runner = runpy.run_path(
        str(Path(__file__).resolve().parents[2] / "evals" / "runner.py")
    )
    cases = runner["load_cases"]()
    assert len(cases) >= 30
    assert {case.category for case in cases} == set(runner["EXPECTED"])
    with pytest.raises(ValidationError):
        runner["Case"].model_validate({**cases[0].model_dump(), "category": "other"})
    assert runner["benchmark"](cases) == {
        "precision": 1,
        "recall": 1,
        "benign_false_positive_rate": 0,
    }
