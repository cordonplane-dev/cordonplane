import asyncio
import re
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from functools import lru_cache
from importlib.util import find_spec
from itertools import islice

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig, RecognizerResult
from pydantic import JsonValue

from app.pii.schemas import RedactionMetadata

# Cover synthetic/reserved numbers too, including the sandbox's invalid SSN area.
PATTERNS = {
    "BEARER_TOKEN": re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]+"),
    "GITHUB_TOKEN": re.compile(r"\b(?:gh[pousr]_|github_pat_)[a-zA-Z0-9_]{12,}"),
    "AWS_ACCESS_KEY": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "API_KEY": re.compile(
        r"(?i)\b(?:sk[-_](?:live_|test_)?[\w-]{10,}|(?:api[-_ ]?key|aws_secret_access_key)\s*[:=]\s*['\"]?[\w./+=~-]+)"
    ),
    "US_SSN": re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    "PHONE_NUMBER": re.compile(
        r"(?<!\d)(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)"
    ),
}
SENSITIVE = {
    "apikey",
    "xapikey",
    "secret",
    "accesstoken",
    "token",
    "awssecretaccesskey",
    "authorization",
    "password",
}


# Bound spaCy CPU contention independently of the default asyncio pool.
_workers = ThreadPoolExecutor(max_workers=2, thread_name_prefix="presidio")
_anonymizer = AnonymizerEngine()


@lru_cache(maxsize=1)
def analyzer(model: str) -> AnalyzerEngine:
    if find_spec(model) is None:
        raise RuntimeError("Configured spaCy model is not installed")
    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": model}],
        }
    )
    return AnalyzerEngine(nlp_engine=provider.create_engine())


def hidden_key(key: str) -> bool:
    return re.sub(r"[^a-z0-9]", "", key.lower()) in SENSITIVE


def field_texts(item: JsonValue, sensitive: bool = False) -> Iterator[str]:
    """Mirror walk's ordinary fields. Sensitive values retain their own handling."""
    if isinstance(item, dict):
        for key, child in item.items():
            if key:
                yield key
            yield from field_texts(child, hidden_key(key))
    elif isinstance(item, list):
        for child in item:
            yield from field_texts(child, sensitive)
    elif not sensitive and (isinstance(item, str) or type(item) is int) and str(item):
        yield str(item)


class PresidioPIIRedactor:
    def __init__(self, model: str = "en_core_web_sm"):
        self.model = model

    async def redact(self, value: JsonValue) -> tuple[JsonValue, dict[str, int]]:
        clean, metadata = await asyncio.get_running_loop().run_in_executor(
            _workers, copy_context().run, self.inspect, value
        )
        return clean, metadata.entity_counts

    def inspect(self, value: JsonValue) -> tuple[JsonValue, RedactionMetadata]:
        counts: Counter[str] = Counter()
        paths: list[str] = []
        # Vectorize only small payloads. No cross-request text or result cache.
        texts = list(islice(field_texts(value), 33))
        engine = analyzer(self.model)
        artifacts = {}
        if 1 < len(texts) <= 32 and sum(map(len, texts)) <= 32768:
            for pair in engine.nlp_engine.process_batch(
                texts, language="en", batch_size=32
            ):
                artifacts[pair[0]] = pair[1]

        def sanitize(text: str, path: str, sensitive: bool = False) -> str:
            if not text:
                return text
            spans = [
                (m.start(), m.end(), kind)
                for kind, pattern in PATTERNS.items()
                for m in pattern.finditer(text)
            ]
            if sensitive and not any(a == 0 and b == len(text) for a, b, _ in spans):
                spans = [(0, len(text), "API_KEY")]
            else:
                findings = engine.analyze(
                    nlp_artifacts=artifacts.get(text),
                    text=text,
                    language="en",
                    entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD"],
                )
                spans.extend(
                    (item.start, item.end, item.entity_type) for item in findings
                )
            if not spans:
                return text
            paths.append(path)
            # Merge overlapping recognizers before replacement to avoid leaking suffixes.
            merged: list[tuple[int, int, str]] = []
            for start, end, kind in sorted(spans, key=lambda s: (s[0], -s[1])):
                if merged and start < merged[-1][1]:
                    a, b, previous = merged[-1]
                    merged[-1] = (a, max(b, end), previous)
                else:
                    merged.append((start, end, kind))
            pieces = []
            offset = 0
            for start, end, kind in merged:
                counts[kind] += 1
                pieces.append(text[offset:start])
                operator = OperatorConfig(
                    "replace", {"new_value": f"<{kind}_{counts[kind]}>"}
                )
                result = _anonymizer.anonymize(
                    text=text[start:end],
                    analyzer_results=[RecognizerResult(kind, 0, end - start, 1.0)],
                    operators={kind: operator},
                )
                pieces.append(result.text)
                offset = end
            return "".join(pieces) + text[offset:]

        def walk(item: JsonValue, path: str, sensitive: bool = False) -> JsonValue:
            if isinstance(item, dict):
                output: dict[str, JsonValue] = {}
                for key, child in item.items():
                    safe_key = sanitize(key, path + ".<key>")
                    if safe_key in output:
                        raise ValueError("Redacted field name collision")
                    hidden = hidden_key(key)
                    output[safe_key] = walk(child, f"{path}.{safe_key}", hidden)
                return output
            if isinstance(item, list):
                return [
                    walk(child, f"{path}[{i}]", sensitive)
                    for i, child in enumerate(item)
                ]
            if (
                isinstance(item, str)
                or isinstance(item, int)
                and not isinstance(item, bool)
            ):
                clean = sanitize(str(item), path, sensitive)
                if clean != str(item):
                    return clean
            return item

        clean = walk(value, "$")
        return clean, RedactionMetadata(
            entity_counts=dict(counts), redacted_field_paths=paths
        )
