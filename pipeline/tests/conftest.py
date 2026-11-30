from datetime import date

import pytest

from config import Settings


@pytest.fixture
def day():
    return date(2025, 3, 5)


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.delenv("BLOG_BASE_URL", raising=False)
    monkeypatch.delenv("GOATCOUNTER_SITE", raising=False)
    monkeypatch.delenv("GOATCOUNTER_TOKEN", raising=False)
    return Settings.load()


@pytest.fixture
def cve(day):
    return dict(
        id="CVE-2025-12345", published=str(day), cvss=9.8, cvss_version="3.1",
        kev=False, description="Cisco Example contains a vulnerability in its web interface.",
    )
