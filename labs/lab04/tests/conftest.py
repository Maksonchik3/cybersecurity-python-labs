"""Спільні фікстури: ізоляція від мережі та синтетична відповідь."""

import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data/nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Заборонити справжні запити Requests і прибрати успадкований ключ."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_path():
    """Повернути шлях до синтетичної відповіді."""
    return SAMPLE_PATH


@pytest.fixture
def payload():
    """Повернути новий словник відповіді для кожного тесту."""
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def cve(payload):
    """Повернути запис cve всередині payload."""
    return payload["vulnerabilities"][0]["cve"]


@pytest.fixture
def cvss(cve):
    """Повернути cvssData єдиної оцінки всередині payload."""
    return cve["metrics"]["cvssMetricV31"][0]["cvssData"]
