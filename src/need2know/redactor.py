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
    # What __init__ does: It connects the redactor to the detector (which finds private
    # values) and the mapping store (which remembers which placeholder stands for which
    # value).
    def __init__(self, detector: Detector, store: MappingStore) -> None:
        self.detector = detector
        self.store = store

    # What redact does: It replaces every private value in a text with its placeholder.
    #
    # It looks up this conversation's mapping, finds the sensitive spans, and rebuilds
    # the text with each one swapped for a placeholder like [PERSON_1]. A value seen
    # before gets the same placeholder again, and a new value gets the next number for
    # its type. It holds the mapping's lock while doing this so two tool calls can't
    # hand out the same number twice. It returns the new text and how many values it
    # replaced.
    def redact(self, text: str, session_id: str) -> Redacted:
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

    # What restore does: It puts the real values back in place of the placeholders.
    #
    # It finds everything shaped like a placeholder and looks each one up in this
    # conversation's mapping. Known ones are swapped for the real value. Unknown ones,
    # for example because the mapping expired, are left alone and listed, so the caller
    # can refuse to save rather than writing "[PERSON_1]" into your file.
    def restore(self, text: str, session_id: str) -> Restored:
        mapping = self.store.get(session_id)
        count, unknown = 0, []

        # What swap does: It handles one placeholder found by restore: it returns the
        # real value if this conversation knows the placeholder, otherwise it notes it
        # as unknown and leaves it as is.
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


# What redact_to_types does: It hides private values by type only, turning "mail
# bob@x.io" into "mail [EMAIL]".
#
# Unlike redact, it doesn't create or use any conversation mapping. It is used to clean
# context before it goes into the corrections log.
def redact_to_types(detector: Detector, text: str) -> str:
    """Replace sensitive spans with `[TYPE]`, with no session mapping. For logs."""
    parts, cursor = [], 0
    for span in detector.detect(text):
        parts.append(text[cursor : span.start])
        parts.append(f"[{span.entity_type}]")
        cursor = span.end
    parts.append(text[cursor:])
    return "".join(parts)
