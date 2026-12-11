from importlib.metadata import version

import mcp
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine


def test_local_email_redaction():
    assert mcp is not None
    assert version("mcp").startswith("2.")
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    })
    analyzer = AnalyzerEngine(nlp_engine=provider.create_engine())
    sample = "Refund 8500 for rahul@example.com"
    findings = analyzer.analyze(text=sample, language="en", entities=["EMAIL_ADDRESS"])
    assert [sample[item.start:item.end] for item in findings] == ["rahul@example.com"]
    result = AnonymizerEngine().anonymize(text=sample, analyzer_results=findings)
    assert result.text == "Refund 8500 for <EMAIL_ADDRESS>"
