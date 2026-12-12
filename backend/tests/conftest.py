"""Pytest fixture isolation for immutable artifact and anchor directories."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from backend.app.config.settings import get_settings


@pytest.fixture(autouse=True)
def _isolated_artifact_storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Isolate artifact/anchor/label directories per test so runs never share disk state."""
    monkeypatch.setenv("ARTIFACT_STORAGE_DIR", str(tmp_path / "artifacts"))
    monkeypatch.setenv("EVALUATOR_LABELS_DIR", str(tmp_path / "eval_labels"))
    monkeypatch.setenv("INLINE_WORKER_EXECUTION", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()
