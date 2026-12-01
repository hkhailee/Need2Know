"""A privacy-safe log of redaction mistakes, for fine-tuning the detector later.

Each entry records what kind of mistake it was and enough about the value to
learn from it, but never the value itself:

- `fingerprint`: keyed HMAC-SHA256 of the value, so repeat reports of the same
  value can be grouped without the value being recoverable from the log. The
  key lives next to the log, created once with owner-only permissions (on Windows the
  user profile folder's access rules protect it instead).
- `shape`: character classes (`Xxxx dd`), as spaCy's word shape.
- `context`: the surrounding text with the value replaced by «TARGET» and every
  other sensitive value replaced by its type, e.g. `[PERSON]`.

To fine-tune GLiNER, fill each context's «TARGET» with synthetic values that
match the shape and entity type, and train on those.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from .redactor import PLACEHOLDER_RE

Kind = Literal["missed", "false_positive", "wrong_type"]
TARGET = "«TARGET»"
MAX_CONTEXT = 500


def word_shape(value: str) -> str:
    """Character-class shape of a value, e.g. "Project Falcon-7" -> "Xxxxx Xxxxx-d".

    Runs longer than four characters are truncated.
    """
    shape, last, run = [], "", 0
    for char in value:
        if char.isupper():
            cls = "X"
        elif char.islower():
            cls = "x"
        elif char.isdigit():
            cls = "d"
        else:
            cls = char
        run = run + 1 if cls == last else 1
        last = cls
        if run <= 4:
            shape.append(cls)
    return "".join(shape)


def _type_only(match: re.Match[str]) -> str:
    # [PERSON_3] -> [PERSON]; indices could link entries to one session.
    return match.group(0).rsplit("_", 1)[0] + "]"


class CorrectionLog:
    def __init__(self, path: Path, key_path: Path) -> None:
        self.path = path
        self._key_path = key_path
        self._key: bytes | None = None
        self._lock = threading.Lock()

    def _load_key(self) -> bytes:
        """Load the HMAC key, creating it (mode 0600, O_EXCL) on first use."""
        if self._key is None:
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(self._key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                self._key = bytes.fromhex(self._key_path.read_text(encoding="ascii").strip())
            else:
                key = secrets.token_bytes(32)
                with os.fdopen(fd, "w", encoding="ascii") as handle:
                    handle.write(key.hex())
                self._key = key
        return self._key

    def fingerprint(self, value: str) -> str:
        """Keyed, case-insensitive HMAC-SHA256 of a value, truncated to 128 bits."""
        digest = hmac.new(self._load_key(), value.casefold().encode(), hashlib.sha256)
        return digest.hexdigest()[:32]

    def record(
        self,
        kind: Kind,
        value: str,
        entity_type: str | None,
        predicted_type: str | None = None,
        context: str | None = None,
        detector: str | None = None,
    ) -> dict:
        """Append one entry. `context` must already be redacted except for `value`,
        or contain the placeholder standing for it."""
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kind": kind,
            "entity_type": entity_type,
            "predicted_type": predicted_type,
            "fingerprint": self.fingerprint(value),
            "length": len(value),
            "tokens": len(value.split()),
            "shape": word_shape(value),
            "context": context,
            "detector": detector,
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        return entry


def scrub_context(context: str, target: str, redact) -> str:
    """Prepare context for the log: mark `target` (a value or a placeholder) as
    «TARGET», redact anything else sensitive, and drop placeholder indices.
    `redact` is a function returning the redacted text."""
    context = context[: MAX_CONTEXT * 2]
    if PLACEHOLDER_RE.fullmatch(target):
        marked = context.replace(target, TARGET)
    else:
        marked = re.sub(re.escape(target), TARGET, context, flags=re.IGNORECASE)
    pieces = marked.split(TARGET)
    scrubbed = TARGET.join(PLACEHOLDER_RE.sub(_type_only, redact(piece)) for piece in pieces)
    return scrubbed[:MAX_CONTEXT]
