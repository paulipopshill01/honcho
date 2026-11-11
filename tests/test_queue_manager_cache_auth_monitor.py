"""Tests for QueueManager's cache-auth liveness monitor (F-3, CWE-754).

Covers the deriver-side integration that check_cache_auth() itself does not
exercise:

- _cache_auth_monitor() touches CACHE_AUTH_LIVENESS_FILE on a successful
  probe and leaves it alone on a failed one, so the docker-compose deriver
  healthcheck (`find ... -newermt '-45 seconds'`) reflects real auth state.
- initialize() seeds the liveness file before the first probe runs, so the
  healthcheck's start_period window sees a fresh file rather than a missing
  one.
- shutdown() cancels the monitor task cleanly (no unhandled exception, no
  hang).

Follows the monkeypatch-based mocking style used in
tests/test_cache_auth_check.py. CACHE_AUTH_LIVENESS_FILE is monkeypatched to
a tmp_path file on the QueueManager class so the real
/tmp/deriver_cache_auth_ok is never touched.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from src.deriver import queue_manager as queue_manager_module
from src.deriver.queue_manager import QueueManager


@pytest.fixture
def liveness_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point CACHE_AUTH_LIVENESS_FILE at a tmp path for the whole test."""
    path = tmp_path / "deriver_cache_auth_ok"
    monkeypatch.setattr(QueueManager, "CACHE_AUTH_LIVENESS_FILE", path)
    # Keep the loop tight so tests don't wait on the real 15s interval.
    monkeypatch.setattr(QueueManager, "CACHE_AUTH_CHECK_INTERVAL_SECONDS", 0.01)
    return path


async def _run_monitor_once(
    manager: QueueManager, monkeypatch: pytest.MonkeyPatch, *, outcome: bool
) -> None:
    """Run _cache_auth_monitor() for exactly one probe, then stop it."""

    probed = asyncio.Event()

    async def fake_check_cache_auth(*, instance_type: str) -> bool:
        assert instance_type == "deriver"
        probed.set()
        return outcome

    monkeypatch.setattr(
        queue_manager_module, "check_cache_auth", fake_check_cache_auth
    )

    task = asyncio.create_task(manager._cache_auth_monitor())  # pyright: ignore[reportPrivateUsage]
    try:
        await asyncio.wait_for(probed.wait(), timeout=2.0)
        # Let the touch (or non-touch) following the probe actually land
        # before we cancel -- the probe result is awaited, then the touch
        # happens, before the loop goes back to waiting on shutdown_event.
        await asyncio.sleep(0.05)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_monitor_touches_liveness_file_on_successful_probe(
    liveness_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = QueueManager()
    assert not liveness_file.exists()

    await _run_monitor_once(manager, monkeypatch, outcome=True)

    assert liveness_file.exists(), (
        "a successful probe must touch CACHE_AUTH_LIVENESS_FILE"
    )


@pytest.mark.asyncio
async def test_monitor_does_not_touch_liveness_file_on_failed_probe(
    liveness_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = QueueManager()
    assert not liveness_file.exists()

    await _run_monitor_once(manager, monkeypatch, outcome=False)

    assert not liveness_file.exists(), (
        "a failed probe must leave the liveness file stale/missing, "
        "never touch it"
    )


@pytest.mark.asyncio
async def test_monitor_does_not_touch_liveness_file_when_probe_raises(
    liveness_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """check_cache_auth() raising is caught and logged, not propagated,

    and must not be mistaken for a successful probe.
    """
    probed = asyncio.Event()

    async def exploding_check_cache_auth(*, instance_type: str) -> bool:
        probed.set()
        raise RuntimeError("boom")

    monkeypatch.setattr(
        queue_manager_module, "check_cache_auth", exploding_check_cache_auth
    )

    manager = QueueManager()
    task = asyncio.create_task(manager._cache_auth_monitor())  # pyright: ignore[reportPrivateUsage]
    try:
        await asyncio.wait_for(probed.wait(), timeout=2.0)
        await asyncio.sleep(0.05)
        assert not task.done(), "an errored probe must not kill the monitor loop"
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert not liveness_file.exists()


@pytest.mark.asyncio
async def test_initialize_seeds_liveness_file_before_first_probe(
    liveness_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """initialize()'s seed-touch must happen before the monitor's first

    probe completes, so the start_period healthcheck window never sees a
    missing file.
    """
    manager = QueueManager()

    # Stub out everything initialize() does besides the two lines under
    # test (signal handlers, reconciler scheduler, polling loop, cleanup)
    # so this test exercises only the seed-then-start-monitor sequence.
    monkeypatch.setattr(
        asyncio.get_event_loop(), "add_signal_handler", lambda *a, **k: None
    )
    monkeypatch.setattr(
        manager.reconciler_scheduler, "start", _noop_async
    )
    monkeypatch.setattr(manager, "_sleep_startup_jitter", _noop_async)
    monkeypatch.setattr(manager, "cleanup", _noop_async)

    first_probe_saw_file_present = False

    async def observing_check_cache_auth(*, instance_type: str) -> bool:
        nonlocal first_probe_saw_file_present
        first_probe_saw_file_present = liveness_file.exists()
        # Stop the polling loop from running forever once we've observed.
        manager.shutdown_event.set()
        return True

    monkeypatch.setattr(
        queue_manager_module, "check_cache_auth", observing_check_cache_auth
    )

    async def fake_polling_loop() -> None:
        # Block until the monitor's probe has fired and set shutdown_event.
        await manager.shutdown_event.wait()

    monkeypatch.setattr(manager, "polling_loop", fake_polling_loop)

    await asyncio.wait_for(manager.initialize(), timeout=5.0)

    assert first_probe_saw_file_present, (
        "initialize() must seed CACHE_AUTH_LIVENESS_FILE before the "
        "monitor's first probe runs"
    )
    # Monitor task must have been started and left runnable/cleaned up by
    # the caller; clean up explicitly in case it's still pending.
    monitor_task = manager._cache_auth_monitor_task  # pyright: ignore[reportPrivateUsage]
    if monitor_task is not None and not monitor_task.done():
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass


async def _noop_async(*_args: object, **_kwargs: object) -> None:
    return None


@pytest.mark.asyncio
async def test_shutdown_cancels_monitor_task_cleanly(
    liveness_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """shutdown() must cancel the monitor task and await it without an

    unhandled exception or hang, even if the monitor is mid-sleep.
    """

    async def fake_check_cache_auth(*, instance_type: str) -> bool:
        return True

    monkeypatch.setattr(
        queue_manager_module, "check_cache_auth", fake_check_cache_auth
    )

    manager = QueueManager()
    manager._cache_auth_monitor_task = asyncio.create_task(  # pyright: ignore[reportPrivateUsage]
        manager._cache_auth_monitor()  # pyright: ignore[reportPrivateUsage]
    )
    # Let the monitor get into its first wait-on-shutdown_event sleep.
    await asyncio.sleep(0.05)

    monkeypatch.setattr(manager.dream_scheduler, "shutdown", _noop_async)
    monkeypatch.setattr(manager.reconciler_scheduler, "shutdown", _noop_async)

    await asyncio.wait_for(
        manager.shutdown(__import__("signal").SIGTERM), timeout=2.0
    )

    monitor_task = manager._cache_auth_monitor_task  # pyright: ignore[reportPrivateUsage]
    assert monitor_task is not None
    assert monitor_task.done()
    assert monitor_task.cancelled() or monitor_task.exception() is None
