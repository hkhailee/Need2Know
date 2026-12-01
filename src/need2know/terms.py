"""User-defined sensitive terms: internal codenames, client names, and so on.

The terms file has one term per line, optionally followed by `|` and a label:

    # comments and blank lines are ignored
    Project Falcon | CODENAME
    Acme Holdings  | CLIENT
    Bluebird

Unlabelled terms use the label TERM. Matching is case-insensitive and on
word boundaries, so "falcon" in "Project falcon" matches but "falconry" does not.
"""

from __future__ import annotations

import re
from pathlib import Path

DEFAULT_LABEL = "TERM"
_LABEL_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def normalize_label(label: str | None) -> str:
    """Uppercase a label, turning spaces and dashes into underscores (default TERM)."""
    label = (label or DEFAULT_LABEL).strip().upper().replace(" ", "_").replace("-", "_")
    if not _LABEL_RE.match(label):
        raise ValueError("labels must be letters, digits and underscores")
    return label


def parse_terms(text: str) -> dict[str, str]:
    terms: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        term, _, label = line.partition("|")
        term = term.strip()
        if term:
            terms[term] = normalize_label(label or None)
    return terms


def load_terms(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    return parse_terms(path.read_text(encoding="utf-8"))


def term_pattern(term: str) -> re.Pattern[str]:
    """Case-insensitive, whole-word pattern that allows any whitespace between words."""
    # \b only works next to word characters, so guard with lookarounds instead.
    escaped = r"\s+".join(re.escape(part) for part in term.split())
    return re.compile(rf"(?<!\w){escaped}(?!\w)", re.IGNORECASE)
