"""Shared helpers. The tests run from a checkout without installing the package."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SAMPLES = ROOT / "samples"
EXPECTED = ROOT / "tests" / "expected"
CASES = ROOT / "tests" / "cases"


def golden_files() -> list[dict]:
    return [json.loads(path.read_text(encoding="utf-8")) for path in sorted(EXPECTED.rglob("*.json"))]


def load_cases(name: str) -> list:
    entries = yaml.safe_load((CASES / name).read_text(encoding="utf-8"))
    return [pytest.param(entry["code"], entry["expect"], id=entry["name"]) for entry in entries]


@pytest.fixture
def settings():
    from api.settings import Settings

    return Settings(scans_per_minute=10_000, live_scans_per_minute=10_000)


@pytest.fixture
def client(settings):
    from fastapi.testclient import TestClient

    from api.main import create_app

    with TestClient(create_app(settings), base_url="http://localhost", raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def no_hidden_engine_error(request, caplog):
    """The engine survives its own mistakes and writes them to the log. In the tests they count as failures."""
    yield
    if request.node.get_closest_marker("engine_error") is None:
        records = [*caplog.get_records("setup"), *caplog.get_records("call")]
        assert not [r.getMessage() for r in records if r.name == "codibis.engine" and r.levelno >= logging.ERROR]
