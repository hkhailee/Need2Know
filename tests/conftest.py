import re

import pytest
from presidio_analyzer import LocalRecognizer, RecognizerResult

from need2know.config import Settings
from need2know.corrections import CorrectionLog
from need2know.detection import Detector


class FakeNer(LocalRecognizer):
    """Stands in for GLiNER: tags a fixed set of names so tests need no model."""

    ENTITIES = {
        "Jane Doe": "PERSON",
        "Ravi Patel": "PERSON",
        "Globex": "ORGANIZATION",
        "Springfield": "LOCATION",
    }

    def __init__(self):
        super().__init__(
            supported_entities=["PERSON", "ORGANIZATION", "LOCATION"], name="FakeNer"
        )

    def load(self):
        pass

    def analyze(self, text, entities, nlp_artifacts=None):
        results = []
        for value, label in self.ENTITIES.items():
            for m in re.finditer(re.escape(value), text):
                results.append(
                    RecognizerResult(
                        label, m.start(), m.end(), 0.9,
                        recognition_metadata={RecognizerResult.RECOGNIZER_NAME_KEY: self.name},
                    )
                )
        return results


@pytest.fixture
def settings(tmp_path):
    root = tmp_path / "files"
    root.mkdir()
    return Settings(root=root, data_dir=tmp_path / "data", ner_enabled=True)


@pytest.fixture
def detector(settings):
    return Detector(
        settings,
        terms={"Project Falcon": "CODENAME", "Initech": "CLIENT"},
        ner_recognizer=FakeNer(),
    )


@pytest.fixture
def corrections(settings):
    return CorrectionLog(settings.corrections_path, settings.fingerprint_key_path)
