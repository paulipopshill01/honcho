"""Tests for src.cache.client.check_cache_auth (F-3, CWE-754).

The underlying incident: api/deriver CACHE_URL carried a retired Redis
requirepass after rotation, cashews' `cache` silently fell back to an
in-memory backend, and `GET /health` (which never touches Redis) stayed
green throughout. These tests cover the two things the fix adds:

1. check_cache_auth() is NOT fooled by the app's own fail-open fallback --
   it always re-probes the real server, independent of whatever `cache`
   has silently degraded to.
2. An AuthenticationError is escalated (ERROR log + cache_auth_failures
   metric), never silently swallowed, regardless of CACHE_URL's
   ``?suppress=true``.

`test_control_actually_fires_against_live_redis` is the acceptance-criterion
(a) check from the F-3 card: it probes the real, running Redis container
with a deliberately wrong password and asserts the control actually flips to
unhealthy -- not just that the code path exists. It is skip-safe when no
Redis is reachable (e.g. a sandboxed CI runner with no docker-compose stack).
"""

from __future__ import annotations

import logging
import socket
from typing import Any
from unittest.mock import Mock

import pytest
from redis import exceptions as redis_exc

from src.cache import client as cache_client
from src.config import settings


def _redis_reachable(host: str = "127.0.0.1", port: int = 6379) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


class _FakeProbe:
    """Stand-in for redis_asyncio.Redis used by check_cache_auth's probe."""

    def __init__(self, *, outcome: Exception | None):
        self._outcome = outcome
        self.closed = False

    async def ping(self) -> bool:
        if self._outcome is not None:
            raise self._outcome
        return True

    async def aclose(self) -> None:
        self.closed = True


@pytest.fixture(autouse=True)
def _enable_cache(monkeypatch: pytest.MonkeyPatch):
    """check_cache_auth short-circuits to True when CACHE.ENABLED is False."""
    monkeypatch.setattr(settings.CACHE, "ENABLED", True)
    monkeypatch.setattr(
        settings.CACHE, "URL", "redis://:placeholder@localhost:6379/0?suppress=true"
    )


@pytest.mark.asyncio
async def test_disabled_cache_short_circuits_to_true(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings.CACHE, "ENABLED", False)
    assert await cache_client.check_cache_auth(instance_type="api") is True


@pytest.mark.asyncio
async def test_authentication_error_returns_false_and_is_escalated(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fake = _FakeProbe(outcome=redis_exc.AuthenticationError("WRONGPASS"))
    monkeypatch.setattr(cache_client.redis_asyncio, "Redis", lambda **_kw: fake)

    record_failure = Mock()
    set_connected_calls: list[tuple[str, bool]] = []

    class _FakeMetrics:
        def record_cache_auth_failure(self, *, instance_type: str) -> None:
            record_failure(instance_type)

        def set_cache_connected(self, *, instance_type: str, connected: bool) -> None:
            set_connected_calls.append((instance_type, connected))

    monkeypatch.setattr(
        "src.telemetry.prometheus.metrics.prometheus_metrics", _FakeMetrics()
    )

    with caplog.at_level(logging.ERROR, logger="src.cache.client"):
        result = await cache_client.check_cache_auth(instance_type="deriver")

    assert result is False
    assert fake.closed, "the probe connection must always be closed"
    record_failure.assert_called_once_with("deriver")
    assert ("deriver", False) in set_connected_calls
    assert any(
        "auth" in r.getMessage().lower() and r.levelno == logging.ERROR
        for r in caplog.records
    ), "an AuthenticationError must produce a visible ERROR log, never silently suppressed"


@pytest.mark.asyncio
async def test_connection_error_returns_false_without_counting_as_auth_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A generic connection failure (wrong host/port) is not an auth failure."""
    fake = _FakeProbe(outcome=redis_exc.ConnectionError("refused"))
    monkeypatch.setattr(cache_client.redis_asyncio, "Redis", lambda **_kw: fake)

    record_failure = Mock()

    class _FakeMetrics:
        def record_cache_auth_failure(self, *, instance_type: str) -> None:
            record_failure(instance_type)

        def set_cache_connected(self, **_kw: Any) -> None:
            pass

    monkeypatch.setattr(
        "src.telemetry.prometheus.metrics.prometheus_metrics", _FakeMetrics()
    )

    result = await cache_client.check_cache_auth(instance_type="api")
    assert result is False
    record_failure.assert_not_called()


@pytest.mark.asyncio
async def test_successful_ping_returns_true_and_sets_connected_gauge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeProbe(outcome=None)
    monkeypatch.setattr(cache_client.redis_asyncio, "Redis", lambda **_kw: fake)

    set_connected_calls: list[tuple[str, bool]] = []

    class _FakeMetrics:
        def record_cache_auth_failure(self, **_kw: Any) -> None:
            raise AssertionError("must not record a failure on success")

        def set_cache_connected(self, *, instance_type: str, connected: bool) -> None:
            set_connected_calls.append((instance_type, connected))

    monkeypatch.setattr(
        "src.telemetry.prometheus.metrics.prometheus_metrics", _FakeMetrics()
    )

    result = await cache_client.check_cache_auth(instance_type="api")
    assert result is True
    assert fake.closed
    assert ("api", True) in set_connected_calls


@pytest.mark.asyncio
async def test_unfooled_by_the_apps_own_fallback_to_in_memory_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The exact bug this fix closes: `cache` degraded to mem:// must not

    make check_cache_auth() report healthy. It never consults `cache` at
    all -- it only matters that the probe sees the real (failing) server.
    """
    from cashews.picklers import PicklerType

    cache_client.cache.setup("mem://?check_interval=0", pickle_type=PicklerType.SQLALCHEMY)
    assert await cache_client.cache.ping()  # the fallback itself "works"

    fake = _FakeProbe(outcome=redis_exc.AuthenticationError("WRONGPASS"))
    monkeypatch.setattr(cache_client.redis_asyncio, "Redis", lambda **_kw: fake)

    class _FakeMetrics:
        def record_cache_auth_failure(self, **_kw: Any) -> None:
            pass

        def set_cache_connected(self, **_kw: Any) -> None:
            pass

    monkeypatch.setattr(
        "src.telemetry.prometheus.metrics.prometheus_metrics", _FakeMetrics()
    )

    # The shared cashews cache reports healthy (mem:// fallback)...
    assert await cache_client.cache.ping()
    # ...but the independent auth probe still reports the real failure.
    assert await cache_client.check_cache_auth(instance_type="api") is False


@pytest.mark.skipif(
    not _redis_reachable(), reason="no Redis reachable on 127.0.0.1:6379"
)
@pytest.mark.asyncio
async def test_control_actually_fires_against_live_redis(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Acceptance criterion (a): a mismatched credential against the REAL,
    running Redis container must flip check_cache_auth() to False within a
    short timeout -- not a mock, the actual control.
    """
    monkeypatch.setattr(
        settings.CACHE,
        "URL",
        # Deliberately wrong: not a real credential, just a probe value that
        # a correctly-configured requirepass Redis will reject.
        "redis://:deliberately-wrong-password-for-f3-control-test@127.0.0.1:6379/0?suppress=true",
    )
    monkeypatch.setattr(settings.CACHE, "CONNECT_TIMEOUT_SECONDS", 2.0)
    result = await cache_client.check_cache_auth(instance_type="api", timeout=2.0)
    assert result is False
