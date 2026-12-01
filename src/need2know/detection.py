"""Sensitive-data detection: Presidio with regex recognizers, GLiNER and custom terms."""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from presidio_analyzer import (
    AnalysisExplanation,
    AnalyzerEngine,
    EntityRecognizer,
    LocalRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpArtifacts
from presidio_analyzer.nlp_engine.no_op_nlp_engine import NoOpNlpEngine
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    CryptoRecognizer,
    EmailRecognizer,
    IbanRecognizer,
    IpRecognizer,
    PhoneRecognizer,
    UsSsnRecognizer,
)

from .config import Settings
from .terms import term_pattern

log = logging.getLogger(__name__)

# Presidio entity names -> the short labels used in placeholders.
PLACEHOLDER_LABELS = {
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "CREDIT_CARD": "CARD",
    "IP_ADDRESS": "IP",
    "IBAN_CODE": "IBAN",
    "US_SSN": "SSN",
    "CRYPTO": "CRYPTO_WALLET",
    "API_KEY": "SECRET",
}

# GLiNER labels (free text prompts) -> Presidio entity names.
GLINER_ENTITY_MAPPING = {
    "person": "PERSON",
    "organization": "ORGANIZATION",
    "company": "ORGANIZATION",
    "location": "LOCATION",
    "address": "LOCATION",
}

# Recognizers that override everything else when spans overlap.
_PRIORITY = {"CustomTermRecognizer": 2, "SecretRecognizer": 1}


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    entity_type: str  # placeholder label, e.g. PERSON, EMAIL, CODENAME
    score: float
    recognizer: str

    def __repr__(self) -> str:  # positions only, never the text
        return f"Span({self.entity_type}, {self.start}:{self.end}, {self.score:.2f})"


class SecretRecognizer(LocalRecognizer):
    """API keys, tokens and private keys. Presidio has no built-in for these.

    Patterns with a `secret` group redact only that group, so `api_key=abc...`
    keeps `api_key=` readable.
    """

    PATTERNS = [
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),  # AWS access key id
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),  # GitHub tokens
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
        re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),  # Anthropic
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),  # OpenAI style
        re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b"),  # Stripe
        re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),  # Slack
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),  # Google API key
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),  # JWT
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"
        ),
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|auth)\w*[\"']?\s*[:=]\s*[\"']?"
            r"(?P<secret>[^\s\"',;]{8,})"
        ),
        re.compile(r"(?i)\bbearer\s+(?P<secret>[A-Za-z0-9_\-\.=]{16,})"),
    ]

    def __init__(self) -> None:
        super().__init__(supported_entities=["API_KEY"], name="SecretRecognizer")

    def load(self) -> None:
        pass

    def analyze(
        self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None
    ) -> list[RecognizerResult]:
        results = []
        for pattern in self.PATTERNS:
            for match in pattern.finditer(text):
                group = "secret" if "secret" in pattern.groupindex else 0
                start, end = match.span(group)
                results.append(
                    RecognizerResult(
                        "API_KEY",
                        start,
                        end,
                        0.95,
                        AnalysisExplanation(self.name, 0.95, pattern_name="secret"),
                        recognition_metadata={
                            RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                            RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                        },
                    )
                )
        return results


class CustomTermRecognizer(LocalRecognizer):
    """Exact (case-insensitive) matches of user-defined terms, each with its own label."""

    def __init__(self, terms: Mapping[str, str]) -> None:
        self._patterns = [(term_pattern(term), label) for term, label in terms.items()]
        labels = sorted(set(terms.values())) or ["TERM"]
        super().__init__(supported_entities=labels, name="CustomTermRecognizer")

    def load(self) -> None:
        pass

    def analyze(
        self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None
    ) -> list[RecognizerResult]:
        results = []
        for pattern, label in self._patterns:
            for match in pattern.finditer(text):
                results.append(
                    RecognizerResult(
                        label,
                        match.start(),
                        match.end(),
                        1.0,
                        AnalysisExplanation(self.name, 1.0),
                        recognition_metadata={
                            RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                            RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                        },
                    )
                )
        return results


def build_gliner_recognizer(settings: Settings) -> EntityRecognizer:
    """Load GLiNER through Presidio's recognizer. Downloads the model on first use."""
    try:
        import gliner  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "GLiNER is not installed, so names, companies and locations would not be "
            "redacted. Install it with `pip install 'need2know[ner]'`, or set "
            "NEED2KNOW_NER=off to run with regex and custom terms only."
        ) from exc
    from presidio_analyzer.predefined_recognizers import GLiNERRecognizer

    return GLiNERRecognizer(
        entity_mapping=GLINER_ENTITY_MAPPING,
        model_name=settings.gliner_model,
        threshold=settings.gliner_threshold,
        flat_ner=True,
    )


class Detector:
    def __init__(
        self,
        settings: Settings,
        terms: Mapping[str, str] | None = None,
        ner_recognizer: EntityRecognizer | None = None,
    ) -> None:
        self._threshold = settings.score_threshold
        self._terms = dict(terms or {})
        registry = RecognizerRegistry(supported_languages=["en"])
        for recognizer in (
            EmailRecognizer(),
            PhoneRecognizer(),
            CreditCardRecognizer(),
            IpRecognizer(),
            IbanRecognizer(),
            UsSsnRecognizer(),
            CryptoRecognizer(),
            SecretRecognizer(),
        ):
            registry.add_recognizer(recognizer)
        if ner_recognizer is None and settings.ner_enabled:
            ner_recognizer = build_gliner_recognizer(settings)
        if ner_recognizer is not None:
            registry.add_recognizer(ner_recognizer)
        self.ner_enabled = ner_recognizer is not None
        nlp_engine = NoOpNlpEngine(models=[{"lang_code": "en", "model_name": "none"}])
        nlp_engine.load()
        self._engine = AnalyzerEngine(
            registry=registry,
            nlp_engine=nlp_engine,
            supported_languages=["en"],
        )

    @property
    def terms(self) -> dict[str, str]:
        return dict(self._terms)

    def detect(
        self,
        text: str,
        extra_terms: Mapping[str, str] | None = None,
        allowed: Iterable[str] = (),
    ) -> list[Span]:
        """Return non-overlapping sensitive spans in `text`, in order."""
        if not text.strip():
            return []
        terms = {**self._terms, **(extra_terms or {})}
        ad_hoc = [CustomTermRecognizer(terms)] if terms else None
        results = self._engine.analyze(
            text=text,
            language="en",
            score_threshold=self._threshold,
            ad_hoc_recognizers=ad_hoc,
        )
        allowed_lower = {value.casefold() for value in allowed}
        spans = []
        for result in results:
            if text[result.start : result.end].casefold() in allowed_lower:
                continue
            name = (result.recognition_metadata or {}).get(
                RecognizerResult.RECOGNIZER_NAME_KEY, ""
            )
            spans.append(
                Span(
                    result.start,
                    result.end,
                    PLACEHOLDER_LABELS.get(result.entity_type, result.entity_type),
                    result.score,
                    name,
                )
            )
        return _resolve_overlaps(spans)


def _resolve_overlaps(spans: list[Span]) -> list[Span]:
    """Keep the strongest span wherever spans overlap: custom terms, then secrets,
    then the highest score, then the longest."""
    ranked = sorted(
        spans,
        key=lambda s: (_PRIORITY.get(s.recognizer, 0), s.score, s.end - s.start),
        reverse=True,
    )
    kept: list[Span] = []
    for span in ranked:
        if all(span.end <= k.start or span.start >= k.end for k in kept):
            kept.append(span)
    return sorted(kept, key=lambda s: s.start)
