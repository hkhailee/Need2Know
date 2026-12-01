from need2know.detection import Detector
from need2know.redactor import Redactor
from need2know.store import InMemoryMappingStore


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_round_trip_and_consistency(detector):
    redactor = Redactor(detector, InMemoryMappingStore(60))
    first = redactor.redact("Jane Doe emailed jane@x.io", "s1")
    assert first.text == "[PERSON_1] emailed [EMAIL_1]"
    second = redactor.redact("Ravi Patel cc'd Jane Doe", "s1")
    assert second.text == "[PERSON_2] cc'd [PERSON_1]"
    restored = redactor.restore("Dear [PERSON_1] and [PERSON_2], see [EMAIL_1].", "s1")
    assert restored.text == "Dear Jane Doe and Ravi Patel, see jane@x.io."
    assert restored.count == 3 and restored.unknown == []


def test_sessions_are_isolated(detector):
    redactor = Redactor(detector, InMemoryMappingStore(60))
    redactor.redact("Jane Doe", "a")
    assert redactor.restore("[PERSON_1]", "b").unknown == ["[PERSON_1]"]


def test_sliding_expiry():
    clock = Clock()
    store = InMemoryMappingStore(10, clock=clock)
    store.get("s").placeholder_for("secret", "TERM")
    clock.now = 8
    assert store.get("s").original_for("[TERM_1]") == "secret"  # refreshes expiry
    clock.now = 17
    assert store.get("s").original_for("[TERM_1]") == "secret"
    clock.now = 28
    assert store.purge_expired() == 1
    assert store.get("s").original_for("[TERM_1]") is None


def test_repr_hides_values():
    store = InMemoryMappingStore(10)
    mapping = store.get("s")
    mapping.placeholder_for("Jane Doe", "PERSON")
    assert "Jane" not in repr(mapping) and "Jane" not in repr(store)
