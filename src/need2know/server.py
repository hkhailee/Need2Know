"""The FastMCP server. Read tools redact; write tools restore locally before saving.

Claude only ever sees placeholders such as `[PERSON_1]`. The real values stay
in this process, mapped per MCP session, and are put back only when a write
tool saves to disk.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from fastmcp import Context, FastMCP
from fastmcp.exceptions import ToolError

from .config import Settings
from .corrections import CorrectionLog, scrub_context
from .detection import Detector
from .redactor import PLACEHOLDER_RE, Redactor, redact_to_types
from .store import InMemoryMappingStore, MappingStore
from .terms import load_terms, normalize_label

# Logs carry counts and entity types only, never text, paths or values.
log = logging.getLogger("need2know")

MAX_READ_BYTES = 2_000_000

INSTRUCTIONS = """\
Files read through this server have private values replaced with placeholders
like [PERSON_1], [EMAIL_2] or [CODENAME_1]. The same value always gets the same
placeholder in this conversation. Keep placeholders exactly as written when you
write or edit files: the server swaps the real values back in locally. You
cannot recover the real values, so do not ask for them.
If you spot something private that was not redacted, call
report_missed_redaction. If the user says a placeholder hides something that
is not private, call report_wrong_redaction.
"""


# Over stdio the client launches one server process per conversation, so the
# process is the session. (ctx.session_id is not stable across calls on stdio.)
PROCESS_SESSION = "process"


def _session_id(ctx: Context) -> str:
    """The HTTP MCP session id when served over HTTP, otherwise the process."""
    try:
        request = getattr(ctx.request_context, "request", None)
    except RuntimeError:
        request = None
    headers = getattr(request, "headers", None)
    return (headers.get("mcp-session-id") if headers else None) or PROCESS_SESSION


def create_server(
    settings: Settings,
    detector: Detector | None = None,
    store: MappingStore | None = None,
    corrections: CorrectionLog | None = None,
) -> FastMCP:
    if detector is None:
        detector = Detector(settings, load_terms(settings.terms_file))
    store = store or InMemoryMappingStore(settings.mapping_ttl_seconds)
    corrections = corrections or CorrectionLog(
        settings.corrections_path, settings.fingerprint_key_path
    )
    redactor = Redactor(detector, store)
    root = settings.root.resolve()
    mcp = FastMCP("need2know", instructions=INSTRUCTIONS, mask_error_details=True)

    def resolve(path: str, session_id: str) -> Path:
        """Restore placeholders in a path and refuse anything outside the root."""
        restored = redactor.restore(path, session_id)
        if restored.unknown:
            raise ToolError("The path has placeholders this session does not know.")
        candidate = (root / restored.text).resolve()
        if candidate != root and root not in candidate.parents:
            raise ToolError("That path is outside the folder this server may use.")
        return candidate

    def read_text(target: Path) -> str:
        if not target.is_file():
            raise ToolError("No such file.")
        if target.stat().st_size > MAX_READ_BYTES:
            raise ToolError(f"File is larger than {MAX_READ_BYTES} bytes.")
        try:
            return target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise ToolError("File is not UTF-8 text.") from None

    def restore_for_write(text: str, session_id: str) -> tuple[str, int]:
        """Restore placeholders for saving; refuse if any are unknown."""
        restored = redactor.restore(text, session_id)
        if restored.unknown:
            # Writing these literally would lose the real values, e.g. after expiry.
            raise ToolError(
                "Unknown placeholders: "
                + ", ".join(restored.unknown)
                + ". They may have expired; read the file again and retry."
            )
        return restored.text, restored.count

    @mcp.tool(annotations={"readOnlyHint": True})
    def read_file(path: str, ctx: Context) -> str:
        """Read a UTF-8 text file. Private values come back as placeholders."""
        sid = _session_id(ctx)
        result = redactor.redact(read_text(resolve(path, sid)), sid)
        log.info("read_file redacted %d spans", result.count)
        return result.text

    @mcp.tool(annotations={"readOnlyHint": True})
    def list_directory(ctx: Context, path: str = ".") -> list[str]:
        """List a folder. Directories end with '/'. Private names are redacted."""
        sid = _session_id(ctx)
        target = resolve(path, sid)
        if not target.is_dir():
            raise ToolError("No such folder.")
        names = sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir())
        return [redactor.redact(name, sid).text for name in names]

    @mcp.tool(annotations={"destructiveHint": True})
    def write_file(path: str, content: str, ctx: Context) -> str:
        """Write a text file, replacing it if it exists. Placeholders are
        restored to their real values before saving."""
        sid = _session_id(ctx)
        target = resolve(path, sid)
        text, count = restore_for_write(content, sid)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        log.info("write_file restored %d placeholders", count)
        return f"Saved {len(text)} characters with {count} placeholders restored."

    @mcp.tool(annotations={"destructiveHint": True})
    def edit_file(path: str, old_text: str, new_text: str, ctx: Context) -> str:
        """Replace one exact occurrence of old_text with new_text in a file.
        Both may contain placeholders, as read_file returned them."""
        sid = _session_id(ctx)
        target = resolve(path, sid)
        current = read_text(target)
        old, _ = restore_for_write(old_text, sid)
        new, count = restore_for_write(new_text, sid)
        occurrences = current.count(old)
        if occurrences != 1:
            raise ToolError(f"old_text must match exactly once; it matched {occurrences} times.")
        target.write_text(current.replace(old, new, 1), encoding="utf-8")
        log.info("edit_file restored %d placeholders", count)
        return f"Edited the file with {count} placeholders restored."

    @mcp.tool
    def report_missed_redaction(
        text: str, entity_type: str, ctx: Context, context: str | None = None
    ) -> str:
        """Report private text that was not redacted. It is redacted from now on
        in this conversation, and a fingerprint (not the text) is logged so the
        detector can be improved.

        text: the exact private text. entity_type: what it is, e.g. PERSON,
        ORGANIZATION, LOCATION, EMAIL, CODENAME. context: optional surrounding
        text as you saw it, to help training.
        """
        if not text.strip():
            raise ToolError("text is empty.")
        try:
            label = normalize_label(entity_type)
        except ValueError as exc:
            raise ToolError(str(exc)) from None
        sid = _session_id(ctx)
        mapping = store.get(sid)
        with mapping.lock:
            mapping.extra_terms[text] = label
            mapping.allowed.discard(text)
        store.save(sid, mapping)
        corrections.record(
            "missed",
            text,
            entity_type=label,
            context=scrub_context(context, text, lambda t: redact_to_types(detector, t))
            if context
            else None,
            detector=settings.gliner_model if detector.ner_enabled else "regex-only",
        )
        placeholder = mapping.placeholder_for(text, label)
        store.save(sid, mapping)
        return f"Thanks. From now on it is redacted as {placeholder}; use that when writing."

    @mcp.tool
    def report_wrong_redaction(
        placeholder: str,
        ctx: Context,
        correct_type: str | None = None,
        context: str | None = None,
    ) -> str:
        """Report a placeholder that hides something that is not private
        (or has the wrong type, if correct_type is given). The value stays hidden
        from you; it is left unredacted in later reads of this conversation
        (or keeps its placeholder if only the type was wrong), and a fingerprint
        is logged for training.
        """
        sid = _session_id(ctx)
        mapping = store.get(sid)
        original = mapping.original_for(placeholder)
        if original is None:
            raise ToolError("Unknown placeholder for this conversation.")
        predicted = mapping.entity_types.get(placeholder)
        label = None
        if correct_type:
            try:
                label = normalize_label(correct_type)
            except ValueError as exc:
                raise ToolError(str(exc)) from None
        else:
            with mapping.lock:
                mapping.allowed.add(original)
                mapping.extra_terms.pop(original, None)
            store.save(sid, mapping)
        corrections.record(
            "wrong_type" if label else "false_positive",
            original,
            entity_type=label,
            predicted_type=predicted,
            context=scrub_context(context, placeholder, lambda t: redact_to_types(detector, t))
            if context
            else None,
            detector=settings.gliner_model if detector.ner_enabled else "regex-only",
        )
        if label:
            return "Thanks, the type correction was logged."
        return "Thanks. It will not be redacted in later reads; the placeholder still works for writing."

    @mcp.tool(annotations={"readOnlyHint": True})
    def privacy_status(ctx: Context) -> dict:
        """How many values of each type are hidden in this conversation, and
        when the mapping expires. Never includes the values."""
        sid = _session_id(ctx)
        mapping = store.get(sid)
        return {
            "hidden_values_by_type": mapping.counts(),
            "expires_in_seconds": round(store.expires_in(sid) or 0),
            "ner": settings.gliner_model if detector.ner_enabled else "off",
            "custom_terms": len(detector.terms),
            "session_terms": len(mapping.extra_terms),
        }

    return mcp


def main() -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=os.environ.get("NEED2KNOW_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    logging.getLogger("presidio-analyzer").setLevel(logging.WARNING)
    settings = Settings.from_env()
    try:
        server = create_server(settings)
    except RuntimeError as exc:
        print(f"need2know: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    server.run()


if __name__ == "__main__":
    main()
