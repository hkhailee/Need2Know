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


# What normalize_label does: It tidies a label into the form used in placeholders.
#
# No label means TERM. Otherwise it is uppercased and spaces and dashes become
# underscores, so "client name" becomes CLIENT_NAME. Anything else unusual is rejected,
# because the label ends up inside [LABEL_1] and has to stay recognisable as a
# placeholder.
def normalize_label(label: str | None) -> str:
    label = (label or DEFAULT_LABEL).strip().upper().replace(" ", "_").replace("-", "_")
    if not _LABEL_RE.match(label):
        raise ValueError("labels must be letters, digits and underscores")
    return label


# What parse_terms does: It reads the text of a terms file and returns each term with
# its label.
#
# Blank lines and lines starting with # are skipped. A line like "Project Falcon |
# CODENAME" gives the term "Project Falcon" with label CODENAME. A line with no "|" gets
# the label TERM.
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


# What load_terms does: It reads your terms file from disk and parses it. If no file is
# configured, it returns no terms.
def load_terms(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    return parse_terms(path.read_text(encoding="utf-8"))


# What term_pattern does: It builds the search pattern for one custom term.
#
# The match ignores case, allows any amount of whitespace between words (so a line break
# inside "Project\nFalcon" still matches), and only matches whole words, so "Initech"
# doesn't match inside "Initechnology".
def term_pattern(term: str) -> re.Pattern[str]:
    # \b only works next to word characters, so guard with lookarounds instead.
    escaped = r"\s+".join(re.escape(part) for part in term.split())
    return re.compile(rf"(?<!\w){escaped}(?!\w)", re.IGNORECASE)
