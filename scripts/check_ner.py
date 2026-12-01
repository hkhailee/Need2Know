"""Check that the real GLiNER model loads and redacts a sample sentence.

Run from the repo root with the virtual environment active:

    python scripts/check_ner.py

The first run downloads the model, a few hundred MB.
"""

from need2know.config import Settings
from need2know.detection import Detector
from need2know.redactor import redact_to_types

SAMPLE = "Jane Doe from Globex (jane@globex.com) runs Project Falcon in Berlin."

detector = Detector(Settings.from_env(), terms={"Project Falcon": "CODENAME"})
print("NER model:", "on" if detector.ner_enabled else "off")
print("Before:", SAMPLE)
print("After: ", redact_to_types(detector, SAMPLE))
