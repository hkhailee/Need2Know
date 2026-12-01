"""Placeholder mappings, scoped to an MCP session.

Mappings hold the real values, so they live only in this process's memory.
They are never written to disk or logged, and their repr never shows values.
`MappingStore` is the seam for adding encrypted local persistence later:
an implementation only has to load, save and expire `SessionMapping`s.
"""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass
class SessionMapping:
    """Everything one session knows: placeholders plus its own corrections."""

    by_original: dict[str, str] = field(default_factory=dict)
    by_placeholder: dict[str, str] = field(default_factory=dict)
    entity_types: dict[str, str] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)
    # Terms reported as missed in this session, redacted from then on.
    extra_terms: dict[str, str] = field(default_factory=dict)
    # Values reported as wrongly redacted in this session, left alone from then on.
    allowed: set[str] = field(default_factory=set)
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)

    def placeholder_for(self, original: str, entity_type: str) -> str:
        """Return the placeholder for `original`, creating one if it is new."""
        with self.lock:
            existing = self.by_original.get(original)
            if existing is not None:
                return existing
            index = self.counters.get(entity_type, 0) + 1
            self.counters[entity_type] = index
            placeholder = f"[{entity_type}_{index}]"
            self.by_original[original] = placeholder
            self.by_placeholder[placeholder] = original
            self.entity_types[placeholder] = entity_type
            return placeholder

    def original_for(self, placeholder: str) -> str | None:
        with self.lock:
            return self.by_placeholder.get(placeholder)

    def counts(self) -> dict[str, int]:
        """Number of distinct values per entity type. Safe to show Claude."""
        with self.lock:
            return dict(self.counters)

    def __repr__(self) -> str:  # never leak values through logs or tracebacks
        return f"SessionMapping(placeholders={len(self.by_placeholder)})"


class MappingStore(ABC):
    @abstractmethod
    def get(self, session_id: str) -> SessionMapping:
        """Return the session's mapping, creating it if needed, and refresh its expiry."""

    @abstractmethod
    def save(self, session_id: str, mapping: SessionMapping) -> None:
        """Persist changes to a mapping. A no-op for in-memory storage."""

    @abstractmethod
    def drop(self, session_id: str) -> None:
        """Forget a session's mapping now."""

    @abstractmethod
    def purge_expired(self) -> int:
        """Forget every expired mapping and return how many were dropped."""

    @abstractmethod
    def expires_in(self, session_id: str) -> float | None:
        """Seconds until the session's mapping expires, or None if there is none."""


class InMemoryMappingStore(MappingStore):
    """Mappings in a dict, each with a sliding expiry refreshed on every access."""

    def __init__(self, ttl_seconds: float, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl_seconds
        self._clock = clock
        self._sessions: dict[str, tuple[SessionMapping, float]] = {}
        self._lock = threading.Lock()

    def get(self, session_id: str) -> SessionMapping:
        now = self._clock()
        with self._lock:
            self._purge_locked(now)
            entry = self._sessions.get(session_id)
            mapping = entry[0] if entry else SessionMapping()
            self._sessions[session_id] = (mapping, now + self._ttl)
            return mapping

    def save(self, session_id: str, mapping: SessionMapping) -> None:
        with self._lock:
            self._sessions[session_id] = (mapping, self._clock() + self._ttl)

    def drop(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def purge_expired(self) -> int:
        with self._lock:
            return self._purge_locked(self._clock())

    def expires_in(self, session_id: str) -> float | None:
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return None
            return max(0.0, entry[1] - self._clock())

    def _purge_locked(self, now: float) -> int:
        """Caller must hold self._lock."""
        expired = [sid for sid, (_, deadline) in self._sessions.items() if deadline <= now]
        for sid in expired:
            del self._sessions[sid]
        return len(expired)

    def __repr__(self) -> str:
        return f"InMemoryMappingStore(sessions={len(self._sessions)})"
