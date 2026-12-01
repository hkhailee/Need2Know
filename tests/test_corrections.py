import json
import os

from need2know.corrections import TARGET, scrub_context, word_shape
from need2know.redactor import redact_to_types


def test_shape():
    assert word_shape("Project Falcon-7") == "Xxxxx Xxxxx-d"
    assert word_shape("AB12") == "XXdd"


def test_entries_never_contain_the_value(corrections):
    corrections.record("missed", "Bluebird", "CODENAME", context=f"ship {TARGET} soon")
    corrections.record("missed", "bluebird", "CODENAME")
    raw = corrections.path.read_text(encoding="utf-8")
    assert "luebird" not in raw
    a, b = [json.loads(line) for line in raw.splitlines()]
    assert a["fingerprint"] == b["fingerprint"]  # same value, any case, groups together
    assert a["shape"] == "Xxxxx" and a["length"] == 8


def test_key_is_private_and_stable(corrections, settings):
    first = corrections.fingerprint("x")
    if os.name != "nt":  # Windows has no Unix permission bits; the user profile's ACLs apply
        assert oct(os.stat(settings.fingerprint_key_path).st_mode & 0o777) == "0o600"
    from need2know.corrections import CorrectionLog
    again = CorrectionLog(settings.corrections_path, settings.fingerprint_key_path)
    assert again.fingerprint("x") == first


def test_scrub_context(detector):
    redact = lambda t: redact_to_types(detector, t)  # noqa: E731
    out = scrub_context("Ask [PERSON_2] about Bluebird, mail bob@x.io", "Bluebird", redact)
    assert out == f"Ask [PERSON] about {TARGET}, mail [EMAIL]"
    out = scrub_context("Ask [PERSON_2] about [LOCATION_1]", "[LOCATION_1]", redact)
    assert out == f"Ask [PERSON] about {TARGET}"
