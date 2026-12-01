from need2know.detection import Detector


def labels(detector, text):
    return [(text[s.start:s.end], s.entity_type) for s in detector.detect(text)]


def test_structured_data(detector):
    text = (
        "Mail jane.doe@example.com or call +1 415 555 0132. "
        "Card 4111 1111 1111 1111, key AKIAIOSFODNN7EXAMPLE."
    )
    found = labels(detector, text)
    assert ("jane.doe@example.com", "EMAIL") in found
    assert ("+1 415 555 0132", "PHONE") in found
    assert ("4111 1111 1111 1111", "CARD") in found
    assert ("AKIAIOSFODNN7EXAMPLE", "SECRET") in found


def test_secret_assignment_keeps_the_label(detector):
    text = 'api_key = "Zk29dhs8Q7slQ0pa"'
    assert labels(detector, text) == [("Zk29dhs8Q7slQ0pa", "SECRET")]


def test_tokens(detector):
    for token in [
        "ghp_" + "a" * 36,
        "sk-ant-api03-" + "b" * 30,
        "xoxb-1234567890-abcdefghij",
        "Authorization: Bearer abcdefghijklmnop1234",
    ]:
        assert any(t == "SECRET" for _, t in labels(detector, token)), token


def test_ner_and_custom_terms(detector):
    text = "Jane Doe from Globex in Springfield leads project falcon for INITECH."
    assert labels(detector, text) == [
        ("Jane Doe", "PERSON"),
        ("Globex", "ORGANIZATION"),
        ("Springfield", "LOCATION"),
        ("project falcon", "CODENAME"),
        ("INITECH", "CLIENT"),
    ]


def test_custom_terms_match_whole_words_only(detector):
    assert labels(detector, "Initechnology is unrelated") == []


def test_custom_terms_win_overlaps(settings):
    from conftest import FakeNer

    d = Detector(settings, terms={"Jane Doe Holdings": "CLIENT"}, ner_recognizer=FakeNer())
    assert labels(d, "Paid Jane Doe Holdings.") == [("Jane Doe Holdings", "CLIENT")]


def test_allow_list_and_session_terms(detector):
    text = "Jane Doe met Bob Smith."
    spans = detector.detect(text, extra_terms={"Bob Smith": "PERSON"}, allowed={"jane doe"})
    assert [(text[s.start:s.end], s.entity_type) for s in spans] == [("Bob Smith", "PERSON")]


def test_regex_only_mode(settings):
    from dataclasses import replace
    d = Detector(replace(settings, ner_enabled=False))
    assert not d.ner_enabled
    assert labels(d, "Jane Doe <jane@x.io>") == [("jane@x.io", "EMAIL")]


def test_missing_gliner_fails_loudly(settings, monkeypatch):
    import builtins
    import pytest

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "gliner":
            raise ImportError
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="NEED2KNOW_NER=off"):
        Detector(settings)


def test_span_repr_hides_text(detector):
    spans = detector.detect("Jane Doe")
    assert "Jane" not in repr(spans)


def test_gliner_wiring(settings, monkeypatch):
    """Presidio's GLiNERRecognizer is configured with our labels and mapping.
    The model itself is faked, so this needs neither torch nor a download."""
    import sys
    import types

    from presidio_analyzer.predefined_recognizers.ner import gliner_recognizer

    class FakeModel:
        labels_seen = None

        def predict_entities(self, text, labels, **kwargs):
            FakeModel.labels_seen = labels
            i = text.index("Maria Silva")
            j = text.index("Umbrella Corp")
            return [
                {"label": "person", "start": i, "end": i + 11, "score": 0.9},
                {"label": "company", "start": j, "end": j + 13, "score": 0.8},
            ]

    loaded = {}

    class FakeGLiNER:
        @staticmethod
        def from_pretrained(name, **kwargs):
            loaded["name"] = name
            return FakeModel()

    monkeypatch.setitem(sys.modules, "gliner", types.ModuleType("gliner"))
    monkeypatch.setattr(gliner_recognizer, "GLiNER", FakeGLiNER)
    monkeypatch.setenv("PRESIDIO_DEVICE", "cpu")

    d = Detector(settings)
    assert d.ner_enabled and loaded["name"] == settings.gliner_model
    assert labels(d, "Maria Silva joined Umbrella Corp.") == [
        ("Maria Silva", "PERSON"),
        ("Umbrella Corp", "ORGANIZATION"),
    ]
    assert {"person", "organization", "company", "location"} <= set(FakeModel.labels_seen)
