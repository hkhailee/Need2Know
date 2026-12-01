"""Swap sensitive spans for placeholders, and placeholders back for real values."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .detection import Detector
from .store import MappingStore

PLACEHOLDER_RE = re.compile(r"\[[A-Z][A-Z0-9_]*_\d+\]")


@dataclass
class Redacted:
    text: str
    count: int


@dataclass
class Restored:
    text: str
    count: int
    # Placeholder-shaped tokens this session has no value for (e.g. expired).
    unknown: list[str] = field(default_factory=list)


class Redactor:
    def __init__(self, detector: Detector, store: MappingStore) -> None:
        self.detector = detector
        self.store = store

    def redact(self, text: str, session_id: str) -> Redacted:
        """Replace sensitive spans with this session's placeholders."""
        mapping = self.store.get(session_id)
        with mapping.lock:
            spans = self.detector.detect(text, mapping.extra_terms, mapping.allowed)
            parts, cursor = [], 0
            for span in spans:
                parts.append(text[cursor : span.start])
                parts.append(mapping.placeholder_for(text[span.start : span.end], span.entity_type))
                cursor = span.end
            parts.append(text[cursor:])
        self.store.save(session_id, mapping)
        return Redacted("".join(parts), len(spans))

    def restore(self, text: str, session_id: str) -> Restored:
        """Swap known placeholders back to real values and list unknown ones."""
        mapping = self.store.get(session_id)
        count, unknown = 0, []

        def swap(match: re.Match[str]) -> str:
            nonlocal count
            original = mapping.original_for(match.group(0))
            if original is None:
                unknown.append(match.group(0))
                return match.group(0)
            count += 1
            return original

        restored = PLACEHOLDER_RE.sub(swap, text)
        return Restored(restored, count, sorted(set(unknown)))


def redact_to_types(detector: Detector, text: str) -> str:
    """Replace sensitive spans with `[TYPE]`, with no session mapping. For logs."""
    parts, cursor = [], 0
    for span in detector.detect(text):
        parts.append(text[cursor : span.start])
        parts.append(f"[{span.entity_type}]")
        cursor = span.end
    parts.append(text[cursor:])
    return "".join(parts)
