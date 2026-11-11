"""Tests for the /health/ready endpoint (F-3, CWE-754).

Unlike /health (bare liveness, always 200), /health/ready must reflect
check_cache_auth()'s outcome: 200 when the cache authenticates, 503 when it
does not -- so the api service's docker healthcheck (wired to this endpoint
in docker-compose.yml) actually goes unhealthy on a bad credential instead
of staying green.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from src import main as main_module


def test_health_is_always_ok_and_never_touches_cache(
    client: TestClient, monkeypatch
) -> None:
    async def explode(**_kw):
        raise AssertionError("/health must never call check_cache_auth")

    monkeypatch.setattr(main_module, "check_cache_auth", explode)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ready_is_200_when_cache_auth_succeeds(
    client: TestClient, monkeypatch
) -> None:
    async def fake_check_cache_auth(*, instance_type: str) -> bool:
        assert instance_type == "api"
        return True

    monkeypatch.setattr(main_module, "check_cache_auth", fake_check_cache_auth)
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_ready_is_503_when_cache_auth_fails(
    client: TestClient, monkeypatch
) -> None:
    """The acceptance-criterion (a) behavior at the HTTP layer: a broken
    cache credential must flip this endpoint unhealthy, not stay green.
    """

    async def fake_check_cache_auth(*, instance_type: str) -> bool:
        return False

    monkeypatch.setattr(main_module, "check_cache_auth", fake_check_cache_auth)
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert "cache" in response.json()["detail"].lower()
