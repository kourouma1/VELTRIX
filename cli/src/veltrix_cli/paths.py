"""Where the CLI keeps its configuration and data. Overridable for tests, containers and CI."""

import os
from pathlib import Path

from platformdirs import user_config_path, user_data_path

APP_NAME = "veltrix"


def config_dir() -> Path:
    override = os.environ.get("VELTRIX_CONFIG_DIR")
    return Path(override).expanduser() if override else user_config_path(APP_NAME, appauthor=False)


def data_dir() -> Path:
    override = os.environ.get("VELTRIX_DATA_DIR")
    return Path(override).expanduser() if override else user_data_path(APP_NAME, appauthor=False)


def evidence_dir() -> Path:
    """Where raw source responses are kept, one file per SHA-256."""
    return data_dir() / "evidence"


def tsa_roots_dir() -> Path:
    """Root certificates of the timestamp authorities the analyst trusts (owner-only)."""
    return data_dir() / "tsa-roots"


def keys_dir() -> Path:
    """Where the seal key is kept (owner-only)."""
    return data_dir() / "keys"


def default_config_file() -> Path:
    return config_dir() / "config.yaml"


def ensure_private_dir(path: Path) -> Path:
    """Create a directory readable by its owner only (it may hold investigation data)."""
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path
