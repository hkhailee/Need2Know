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

    # What placeholder_for does: It gives back the placeholder for a value, making a new
    # one if the value is new.
    #
    # A value seen before always gets the same placeholder. A new value gets the next
    # number for its type, so the second person is [PERSON_2]. It records the link both
    # ways (value to placeholder and back) plus the type. The lock stops two tool calls
    # from handing out the same number at once.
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

    # What original_for does: It looks up the real value behind a placeholder, or
    # returns None if this conversation never created it.
    def original_for(self, placeholder: str) -> str | None:
        with self.lock:
            return self.by_placeholder.get(placeholder)

    # What counts does: It says how many different values of each type are hidden, like
    # {"PERSON": 2, "EMAIL": 1}. Only numbers, so it's safe to show Claude.
    def counts(self) -> dict[str, int]:
        """Number of distinct values per entity type. Safe to show Claude."""
        with self.lock:
            return dict(self.counters)

    # What __repr__ does: It controls how the mapping prints. It shows only how many
    # placeholders exist, so logs or error messages can never reveal a value.
    def __repr__(self) -> str:  # never leak values through logs or tracebacks
        return f"SessionMapping(placeholders={len(self.by_placeholder)})"


class MappingStore(ABC):
    # What get does: Contract. Any storage must return this conversation's mapping,
    # create it if it doesn't exist, and push its expiry back because it was just used.
    @abstractmethod
    def get(self, session_id: str) -> SessionMapping:
        """Return the session's mapping, creating it if needed, and refresh its expiry."""

    # What save does: Contract. Any storage must keep the latest version of a mapping.
    # For in-memory storage this mostly refreshes the expiry. An encrypted on-disk
    # storage added later would write it here.
    @abstractmethod
    def save(self, session_id: str, mapping: SessionMapping) -> None:
        """Persist changes to a mapping. A no-op for in-memory storage."""

    # What drop does: Contract. Any storage must be able to forget a conversation's
    # mapping immediately.
    @abstractmethod
    def drop(self, session_id: str) -> None:
        """Forget a session's mapping now."""

    # What purge_expired does: Contract. Any storage must be able to delete every
    # mapping whose time is up and report how many it deleted.
    @abstractmethod
    def purge_expired(self) -> int:
        """Forget every expired mapping and return how many were dropped."""

    # What expires_in does: Contract. Any storage must be able to say how many seconds a
    # conversation's mapping has left, or None if there isn't one.
    @abstractmethod
    def expires_in(self, session_id: str) -> float | None:
        """Seconds until the session's mapping expires, or None if there is none."""


class InMemoryMappingStore(MappingStore):
    """Mappings in a dict, each with a sliding expiry refreshed on every access."""

    # What __init__ does: It sets up storage that keeps mappings only in this program's
    # memory.
    #
    # ttl_seconds is how long a mapping survives without being used. clock is normally
    # the system clock; tests pass a fake one so they can "fast forward" time.
    def __init__(self, ttl_seconds: float, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl_seconds
        self._clock = clock
        self._sessions: dict[str, tuple[SessionMapping, float]] = {}
        self._lock = threading.Lock()

    # What get does: It returns this conversation's mapping, creating an empty one if
    # needed.
    #
    # First it clears out anything expired. Then, because the mapping is being used, it
    # resets its expiry to a full TTL from now. That is the "sliding" expiry: a mapping
    # only expires after a stretch of not being used.
    def get(self, session_id: str) -> SessionMapping:
        now = self._clock()
        with self._lock:
            self._purge_locked(now)
            entry = self._sessions.get(session_id)
            mapping = entry[0] if entry else SessionMapping()
            self._sessions[session_id] = (mapping, now + self._ttl)
            return mapping

    # What save does: It stores the mapping and resets its expiry. Nothing is written to
    # disk.
    def save(self, session_id: str, mapping: SessionMapping) -> None:
        with self._lock:
            self._sessions[session_id] = (mapping, self._clock() + self._ttl)

    # What drop does: It forgets a conversation's mapping right away. Doing it for a
    # conversation that has no mapping is harmless.
    def drop(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    # What purge_expired does: It deletes every mapping whose time is up and returns how
    # many it deleted.
    def purge_expired(self) -> int:
        with self._lock:
            return self._purge_locked(self._clock())

    # What expires_in does: It returns how many seconds this conversation's mapping has
    # left (never below zero), or None if there isn't one. It doesn't refresh the
    # expiry.
    def expires_in(self, session_id: str) -> float | None:
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return None
            return max(0.0, entry[1] - self._clock())

    # What _purge_locked does: It does the actual deleting of expired mappings.
    #
    # It must only be called while the store's lock is held, which is why get and
    # purge_expired take the lock first and then call it.
    def _purge_locked(self, now: float) -> int:
        expired = [sid for sid, (_, deadline) in self._sessions.items() if deadline <= now]
        for sid in expired:
            del self._sessions[sid]
        return len(expired)

    # What __repr__ does: It controls how the store prints. It shows only how many
    # conversations it holds, never any values.
    def __repr__(self) -> str:
        return f"InMemoryMappingStore(sessions={len(self._sessions)})"
