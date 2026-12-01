"""Settings, read from NEED2KNOW_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


# What _env_bool does: It reads an on/off setting from an environment variable.
#
# If the variable isn't set, it uses the default. Otherwise anything except "0",
# "false", "no", "off" or an empty value counts as on, so NEED2KNOW_NER=off turns NER
# off.
def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


@dataclass(frozen=True)
class Settings:
    # Directory the file tools may read and write. Paths outside it are refused.
    root: Path = field(default_factory=Path.cwd)
    # Sliding expiry for a session's placeholder mappings, in seconds.
    mapping_ttl_seconds: int = 3600
    # Minimum detector confidence for a span to be redacted.
    score_threshold: float = 0.35
    # GLiNER NER for names, companies and locations.
    ner_enabled: bool = True
    gliner_model: str = "urchade/gliner_multi_pii-v1"
    gliner_threshold: float = 0.5
    # Optional file of custom terms (codenames, client names). See terms.py.
    terms_file: Path | None = None
    # Where corrections are logged and the key used to fingerprint them.
    data_dir: Path = field(default_factory=lambda: Path.home() / ".need2know")

    # What corrections_path does: It gives the location of the corrections log file,
    # inside the data folder (~/.need2know by default).
    @property
    def corrections_path(self) -> Path:
        return self.data_dir / "corrections.jsonl"

    # What fingerprint_key_path does: It gives the location of the secret key used to
    # fingerprint corrections, inside the data folder.
    @property
    def fingerprint_key_path(self) -> Path:
        return self.data_dir / "fingerprint.key"

    # What from_env does: It builds the server's settings from NEED2KNOW_* environment
    # variables.
    #
    # Any variable you don't set keeps its default. Paths are expanded (so ~ works) and
    # the root folder is turned into a full absolute path, so later checks on "is this
    # file inside the root?" are reliable.
    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        defaults = cls()
        terms = env.get("NEED2KNOW_TERMS_FILE")
        return cls(
            root=Path(env.get("NEED2KNOW_ROOT", defaults.root)).expanduser().resolve(),
            mapping_ttl_seconds=int(
                env.get("NEED2KNOW_MAPPING_TTL", defaults.mapping_ttl_seconds)
            ),
            score_threshold=float(
                env.get("NEED2KNOW_SCORE_THRESHOLD", defaults.score_threshold)
            ),
            ner_enabled=_env_bool("NEED2KNOW_NER", defaults.ner_enabled),
            gliner_model=env.get("NEED2KNOW_GLINER_MODEL", defaults.gliner_model),
            gliner_threshold=float(
                env.get("NEED2KNOW_GLINER_THRESHOLD", defaults.gliner_threshold)
            ),
            terms_file=Path(terms).expanduser() if terms else None,
            data_dir=Path(env.get("NEED2KNOW_DATA_DIR", defaults.data_dir)).expanduser(),
        )
