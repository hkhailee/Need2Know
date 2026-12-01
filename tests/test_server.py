import asyncio
import json
import logging

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from need2know.server import create_server
from need2know.store import InMemoryMappingStore

SECRET_DOC = (
    "Jane Doe (jane.doe@example.com) owns Project Falcon for Initech.\n"
    "Prod key: AKIAIOSFODNN7EXAMPLE\n"
)
ORIGINALS = ["Jane Doe", "jane.doe@example.com", "Project Falcon", "Initech", "AKIAIOSFODNN7EXAMPLE"]


@pytest.fixture
def server(settings, detector, corrections):
    (settings.root / "notes.txt").write_text(SECRET_DOC, encoding="utf-8")
    return create_server(settings, detector=detector, corrections=corrections)


def call(server, *calls):
    """Run tool calls in one client session; return each call's result data."""

    async def run():
        out = []
        async with Client(server) as client:
            for name, args in calls:
                try:
                    result = await client.call_tool(name, args)
                    out.append(result.data)
                except ToolError as exc:
                    out.append(exc)
        return out

    return asyncio.run(run())


def test_read_redacts_everything(server):
    (text,) = call(server, ("read_file", {"path": "notes.txt"}))
    for original in ORIGINALS:
        assert original not in text
    assert text.startswith("[PERSON_1] ([EMAIL_1]) owns [CODENAME_1] for [CLIENT_1].")
    assert "[SECRET_1]" in text


def test_write_restores_locally(server, settings):
    read, msg = call(
        server,
        ("read_file", {"path": "notes.txt"}),
        ("write_file", {"path": "out/summary.md", "content": "Owner: [PERSON_1] <[EMAIL_1]>"}),
    )
    assert "Jane" not in msg and "2 placeholders restored" in msg
    assert (settings.root / "out/summary.md").read_text(encoding="utf-8") == "Owner: Jane Doe <jane.doe@example.com>"


def test_edit_with_placeholders(server, settings):
    call(
        server,
        ("read_file", {"path": "notes.txt"}),
        ("edit_file", {"path": "notes.txt", "old_text": "owns [CODENAME_1]",
                       "new_text": "handed [CODENAME_1] to [PERSON_1]"}),
    )
    assert "handed Project Falcon to Jane Doe for Initech" in (settings.root / "notes.txt").read_text(encoding="utf-8")


def test_unknown_placeholders_refuse_to_write(server, settings):
    (err,) = call(server, ("write_file", {"path": "x.txt", "content": "Hi [PERSON_1]"}))
    assert isinstance(err, ToolError)
    assert not (settings.root / "x.txt").exists()


def test_expired_mapping_cannot_restore(settings, detector, corrections):
    (settings.root / "notes.txt").write_text(SECRET_DOC, encoding="utf-8")
    store = InMemoryMappingStore(0)  # everything expires immediately
    server = create_server(settings, detector=detector, store=store, corrections=corrections)
    _, err = call(
        server,
        ("read_file", {"path": "notes.txt"}),
        ("write_file", {"path": "x.txt", "content": "[PERSON_1]"}),
    )
    assert isinstance(err, ToolError) and "expired" in str(err)
    assert not (settings.root / "x.txt").exists()


def test_paths_stay_inside_root(server):
    (err,) = call(server, ("read_file", {"path": "../../etc/passwd"}))
    assert isinstance(err, ToolError) and "outside" in str(err)


def test_directory_names_are_redacted(server, settings):
    (settings.root / "Jane Doe resume.txt").write_text("x", encoding="utf-8")
    (names,) = call(server, ("list_directory", {}))
    assert "[PERSON_1] resume.txt" in names
    (content,) = call(server, ("list_directory", {}), ("read_file", {"path": "[PERSON_1] resume.txt"}))[1:]
    assert content == "x"


def test_report_missed(server, settings):
    (settings.root / "plan.txt").write_text("Bluebird ships Friday. Bluebird is late.", encoding="utf-8")
    first, report, second, status = call(
        server,
        ("read_file", {"path": "plan.txt"}),
        ("report_missed_redaction", {"text": "Bluebird", "entity_type": "codename",
                                     "context": "[PERSON_1] said Bluebird ships Friday"}),
        ("read_file", {"path": "plan.txt"}),
        ("privacy_status", {}),
    )
    assert "Bluebird" in first
    assert "[CODENAME_1]" in report
    assert second == "[CODENAME_1] ships Friday. [CODENAME_1] is late."
    assert status["session_terms"] == 1
    log = settings.corrections_path.read_text(encoding="utf-8")
    assert "Bluebird" not in log
    entry = json.loads(log)
    assert entry["kind"] == "missed" and entry["context"] == "[PERSON] said «TARGET» ships Friday"


def test_report_wrong(server, settings):
    first, report, second, written = call(
        server,
        ("read_file", {"path": "notes.txt"}),
        ("report_wrong_redaction", {"placeholder": "[CLIENT_1]"}),
        ("read_file", {"path": "notes.txt"}),
        ("write_file", {"path": "o.txt", "content": "[CLIENT_1]"}),
    )
    assert "Initech" not in report
    assert "Initech" in second  # the user said it is not private
    assert (settings.root / "o.txt").read_text(encoding="utf-8") == "Initech"
    entry = json.loads(settings.corrections_path.read_text(encoding="utf-8"))
    assert entry["kind"] == "false_positive" and entry["predicted_type"] == "CLIENT"
    assert "Initech" not in settings.corrections_path.read_text(encoding="utf-8")


def test_report_wrong_type_keeps_it_hidden(server, settings):
    _, _, second = call(
        server,
        ("read_file", {"path": "notes.txt"}),
        ("report_wrong_redaction", {"placeholder": "[CLIENT_1]", "correct_type": "ORGANIZATION"}),
        ("read_file", {"path": "notes.txt"}),
    )
    assert "Initech" not in second
    assert json.loads(settings.corrections_path.read_text(encoding="utf-8"))["kind"] == "wrong_type"


def test_status_has_no_values(server):
    _, status = call(server, ("read_file", {"path": "notes.txt"}), ("privacy_status", {}))
    assert status["hidden_values_by_type"] == {"PERSON": 1, "EMAIL": 1, "CODENAME": 1, "CLIENT": 1, "SECRET": 1}
    for original in ORIGINALS:
        assert original not in json.dumps(status)


def test_logs_never_contain_values(server, caplog):
    caplog.set_level(logging.DEBUG)
    call(
        server,
        ("read_file", {"path": "notes.txt"}),
        ("write_file", {"path": "o.txt", "content": "[PERSON_1] [SECRET_1]"}),
        ("report_missed_redaction", {"text": "Bluebird", "entity_type": "CODENAME"}),
        ("read_file", {"path": "missing.txt"}),
    )
    for original in ORIGINALS + ["Bluebird"]:
        assert original not in caplog.text
