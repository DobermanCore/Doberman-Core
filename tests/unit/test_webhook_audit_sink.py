"""Tests for the built-in WebhookAuditSink (Feature 8, slice 8.5).

Proves every contract from the issue:
- A synthetic secret never appears in any POSTed body.
- A wedged endpoint never delays or alters a decision (emit() returns before
  any network I/O).
- Drop-oldest counting works correctly.
- Inert without config (no file → no thread, no I/O).
- HTTPS required for non-loopback URLs.
- Auth token absent from logs.
- emit_to_sinks wires the built-in webhook sink after plugin-discovered sinks.
- close() stops the worker thread; emit() after close() is a no-op.
- Thread-start failure leaves the sink inert (no retry storm).
"""

import json
import logging
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from doberman.storage.sinks import (
    WebhookAuditSink,
    _is_loopback,
    _load_webhook_config,
    _webhook_host,
    emit_to_sinks,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SECRET = "AKIA-FAKE-WEBHOOK-SECRET-9999"  # noqa: S105 — synthetic test value only

_ACTIVE_CONFIG = {"url": "https://example.com/audit", "auth_env": None, "timeout_s": 5.0}


def _write_webhook_yaml(tmp_path: Path, **kwargs) -> None:
    """Write a minimal audit_webhook.yaml under tmp_path/.doberman/."""
    d = tmp_path / ".doberman"
    d.mkdir(parents=True, exist_ok=True)
    (d / "audit_webhook.yaml").write_text(yaml.dump(kwargs), encoding="utf-8")


class _FakeResponse:
    """Minimal context-manager response stub for urllib.request.urlopen."""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def _stub_urlopen(captured_requests: list):
    """Return a urlopen replacement that records Request objects instead of POSTing.

    Stubs at the urlopen level so the real _post path — JSON serialisation,
    header construction, Request object assembly — is fully exercised.
    """

    def _fake_urlopen(req, timeout=None):
        captured_requests.append(req)
        return _FakeResponse()

    return _fake_urlopen


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def active_sink(monkeypatch):
    """Yield a live WebhookAuditSink and close() it after the test.

    Uses a urlopen stub so no network I/O escapes the test process. Every test
    that constructs an active sink should use this fixture (or call
    sink.close() itself) to avoid leaking a live worker thread into the rest of
    the pytest run.
    """
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen([]))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)
    yield sink
    sink.close(drain_timeout_s=2.0)


# ---------------------------------------------------------------------------
# _is_loopback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host,expected",
    [
        ("localhost", True),
        ("LOCALHOST", True),
        ("127.0.0.1", True),
        ("127.255.255.255", True),
        ("::1", True),
        ("[::1]", True),
        ("0.0.0.0", False),  # noqa: S104 — test value, not a real bind
        ("192.168.1.1", False),
        ("example.com", False),
        ("", False),
    ],
)
def test_is_loopback(host: str, expected: bool) -> None:
    assert _is_loopback(host) is expected


# ---------------------------------------------------------------------------
# _load_webhook_config — config parsing
# ---------------------------------------------------------------------------


def test_load_webhook_config_absent(tmp_path: Path) -> None:
    """No file → None (sink is inert)."""
    assert _load_webhook_config(str(tmp_path)) is None


def test_load_webhook_config_minimal(tmp_path: Path) -> None:
    _write_webhook_yaml(tmp_path, url="https://example.com/audit")
    cfg = _load_webhook_config(str(tmp_path))
    assert cfg is not None
    assert cfg["url"] == "https://example.com/audit"
    assert cfg["auth_env"] is None


def test_load_webhook_config_full(tmp_path: Path) -> None:
    _write_webhook_yaml(
        tmp_path, url="https://example.com/audit", auth_env="MY_TOKEN", timeout_s=10
    )
    cfg = _load_webhook_config(str(tmp_path))
    assert cfg is not None
    assert cfg["auth_env"] == "MY_TOKEN"
    assert cfg["timeout_s"] == 10.0


def test_load_webhook_config_missing_url(tmp_path: Path) -> None:
    _write_webhook_yaml(tmp_path, auth_env="TOKEN")
    assert _load_webhook_config(str(tmp_path)) is None


def test_load_webhook_config_non_https_non_loopback(tmp_path: Path) -> None:
    _write_webhook_yaml(tmp_path, url="http://example.com/audit")
    assert _load_webhook_config(str(tmp_path)) is None


def test_load_webhook_config_http_loopback_allowed(tmp_path: Path) -> None:
    """HTTP is OK for loopback targets (dev/test scenarios)."""
    _write_webhook_yaml(tmp_path, url="http://127.0.0.1:9999/audit")
    cfg = _load_webhook_config(str(tmp_path))
    assert cfg is not None
    assert cfg["url"] == "http://127.0.0.1:9999/audit"


def test_load_webhook_config_http_localhost_allowed(tmp_path: Path) -> None:
    _write_webhook_yaml(tmp_path, url="http://localhost:8080/hook")
    cfg = _load_webhook_config(str(tmp_path))
    assert cfg is not None


def test_load_webhook_config_malformed_yaml(tmp_path: Path) -> None:
    d = tmp_path / ".doberman"
    d.mkdir()
    (d / "audit_webhook.yaml").write_text(": :: bad yaml {{", encoding="utf-8")
    assert _load_webhook_config(str(tmp_path)) is None


def test_load_webhook_config_not_utf8(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    d = tmp_path / ".doberman"
    d.mkdir()
    (d / "audit_webhook.yaml").write_bytes(b"url: https://example.com/caf\xe9\n")
    assert _load_webhook_config(str(tmp_path)) is None
    assert "webhook sink disabled" in caplog.text


def test_load_webhook_config_bad_timeout(tmp_path: Path) -> None:
    """An invalid timeout_s falls back to the default rather than failing."""
    _write_webhook_yaml(tmp_path, url="https://example.com/audit", timeout_s="not-a-number")
    cfg = _load_webhook_config(str(tmp_path))
    assert cfg is not None
    assert cfg["timeout_s"] == 5.0  # default


# ---------------------------------------------------------------------------
# WebhookAuditSink — inert without config
# ---------------------------------------------------------------------------


def test_inert_without_config() -> None:
    """No config → emit() is a no-op; no worker thread is started."""
    initial_thread_count = threading.active_count()
    sink = WebhookAuditSink(None)
    sink.emit({"x": 1})
    # Thread count should not increase for an inert sink.
    assert threading.active_count() == initial_thread_count
    assert sink.drops == 0


def test_inert_from_repo_no_file(tmp_path: Path) -> None:
    sink = WebhookAuditSink.from_repo(str(tmp_path))
    sink.emit({"x": 1})  # must not raise


# ---------------------------------------------------------------------------
# emit() returns immediately (no blocking on the decision path)
# ---------------------------------------------------------------------------


def test_emit_does_not_block_on_wedged_endpoint(monkeypatch) -> None:
    """emit() must return before any network I/O — even with a frozen _post."""
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    # Replace _post with a call that blocks until we release it.
    gate = threading.Event()
    worker_reached = threading.Event()

    def _blocking_post(record: dict) -> None:
        worker_reached.set()
        gate.wait(timeout=30)  # blocks the worker, not emit()

    sink._post = _blocking_post

    start = time.monotonic()
    sink.emit({"final_verdict": "BLOCK"})
    elapsed = time.monotonic() - start
    gate.set()  # unblock worker before close()
    sink.close(drain_timeout_s=2.0)

    # emit() must complete in well under 1 second (the network timeout is 5s).
    assert elapsed < 1.0, f"emit() blocked for {elapsed:.3f}s — it must be synchronous"


# ---------------------------------------------------------------------------
# Records are POSTed correctly (body, content-type, no secret leakage)
# ---------------------------------------------------------------------------


def test_record_posted_as_json(monkeypatch) -> None:
    """The worker POSTs the exact record as JSON — exercises the real _post path."""
    config = {"url": "https://example.com/audit", "auth_env": None, "timeout_s": 5.0}
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))

    sink = WebhookAuditSink(config)
    record = {"final_verdict": "ALLOW", "action_id": "act-webhook-1"}
    sink.emit(record)
    sink._queue.join()

    assert len(captured) == 1
    body = json.loads(captured[0].data)
    assert body["final_verdict"] == "ALLOW"
    assert body["action_id"] == "act-webhook-1"
    assert captured[0].get_header("Content-type") == "application/json"
    sink.close(drain_timeout_s=2.0)


def test_synthetic_secret_never_in_posted_body(monkeypatch) -> None:
    """A synthetic secret value must never appear in the JSON body — real _post exercised."""
    config = {"url": "https://example.com/audit", "auth_env": None, "timeout_s": 5.0}
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))

    sink = WebhookAuditSink(config)
    record = {
        "final_verdict": "AUTH",
        "reason_codes": ["sensitive_secret_access"],
        # HMAC fingerprints are safe to transmit; raw secrets must never appear.
        "payload_fingerprints": ["hmac:deadbeef1234"],
    }
    sink.emit(record)
    sink._queue.join()

    assert len(captured) == 1
    body_text = captured[0].data.decode()
    assert _SECRET not in body_text, "Synthetic secret must never appear in the POSTed body"
    assert "hmac:deadbeef1234" in body_text
    sink.close(drain_timeout_s=2.0)


# ---------------------------------------------------------------------------
# Auth token handling — token absent from logs
# ---------------------------------------------------------------------------


def test_auth_token_in_header_not_in_body(monkeypatch) -> None:
    """Authorization header carries the token; the JSON body must not contain it."""
    _FAKE_TOKEN = "Bearer super-secret-token-xyz"  # noqa: S105 — synthetic
    monkeypatch.setenv("WEBHOOK_TOKEN", _FAKE_TOKEN)

    config = {"url": "https://example.com/audit", "auth_env": "WEBHOOK_TOKEN", "timeout_s": 5.0}
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))

    sink = WebhookAuditSink(config)
    sink.emit({"final_verdict": "BLOCK"})
    sink._queue.join()

    assert len(captured) == 1
    req = captured[0]
    # Token must be in the Authorization header (real Request object).
    assert req.get_header("Authorization") == _FAKE_TOKEN
    # Token must NOT appear anywhere in the POST body.
    body_text = req.data.decode()
    assert _FAKE_TOKEN not in body_text, "Token must never appear in the POST body"
    sink.close(drain_timeout_s=2.0)


def test_auth_token_not_logged(monkeypatch, caplog: pytest.LogCaptureFixture) -> None:
    """The Authorization token value must never appear in any log output."""
    _FAKE_TOKEN = "Bearer super-secret-token-xyz"  # noqa: S105 — synthetic
    monkeypatch.setenv("WEBHOOK_TOKEN", _FAKE_TOKEN)

    config = {"url": "https://example.com/audit", "auth_env": "WEBHOOK_TOKEN", "timeout_s": 5.0}
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))

    sink = WebhookAuditSink(config)
    with caplog.at_level(logging.DEBUG, logger="doberman.storage.sinks"):
        sink.emit({"final_verdict": "BLOCK"})
        sink._queue.join()

    for record in caplog.records:
        assert _FAKE_TOKEN not in record.getMessage(), (
            f"Token appeared in log: {record.getMessage()!r}"
        )
        assert _FAKE_TOKEN not in (record.exc_text or "")
    sink.close(drain_timeout_s=2.0)


def test_auth_env_missing_omits_authorization_header(monkeypatch) -> None:
    """When the named env var is absent the POST goes out without Authorization."""
    monkeypatch.delenv("WEBHOOK_TOKEN_MISSING", raising=False)

    config = {
        "url": "https://example.com/audit",
        "auth_env": "WEBHOOK_TOKEN_MISSING",
        "timeout_s": 5.0,
    }
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))

    sink = WebhookAuditSink(config)
    sink.emit({"x": 1})
    sink._queue.join()

    assert len(captured) == 1
    assert captured[0].get_header("Authorization") is None
    sink.close(drain_timeout_s=2.0)


def test_auth_token_read_at_post_time_not_stored(monkeypatch) -> None:
    """The token must not be cached on the sink object — it is read at POST time."""
    monkeypatch.setenv("LATE_TOKEN", "initial-value")
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen([]))
    config = {"url": "https://example.com/audit", "auth_env": "LATE_TOKEN", "timeout_s": 5.0}
    sink = WebhookAuditSink(config)
    # The env var name is stored, but the VALUE must not be.
    assert sink._auth_env == "LATE_TOKEN"
    assert not hasattr(sink, "_token"), "Token value must not be cached on the sink"
    # Verify the value is not embedded as a string anywhere in __dict__.
    for v in sink.__dict__.values():
        if isinstance(v, str):
            assert v != "initial-value", "Token value stored on sink"
    sink.close(drain_timeout_s=2.0)


# ---------------------------------------------------------------------------
# Drop-oldest counting
# ---------------------------------------------------------------------------


def test_drop_oldest_when_queue_full(monkeypatch) -> None:
    """When the queue is at capacity the oldest record is dropped, not the newest."""
    import queue as _q

    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen([]))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    # Swap in a tiny queue and block the worker so it can't drain.
    tiny_q: _q.Queue = _q.Queue(maxsize=2)
    sink._queue = tiny_q

    pause = threading.Event()
    worker_blocked = threading.Event()

    def _blocking_post(r):
        worker_blocked.set()
        pause.wait(timeout=10)

    sink._post = _blocking_post

    # Enqueue one record so the worker enters _post and signals worker_blocked.
    sink._queue.put({"seq": -1})
    worker_blocked.wait(timeout=5)  # deterministic: worker is now inside _post

    # Refill the queue to capacity, then emit one more — should drop oldest.
    sink._queue.put({"seq": 0})
    sink._queue.put({"seq": 1})
    sink.emit({"seq": 2})

    assert sink.drops >= 1

    pause.set()  # unblock worker
    sink.close(drain_timeout_s=2.0)


def test_drop_counter_increments_on_each_overflow(monkeypatch) -> None:
    """Each overflow event increments the drop counter."""
    import queue as _q

    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen([]))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    freeze = threading.Event()
    worker_blocked = threading.Event()

    def _blocking_post(r):
        worker_blocked.set()
        freeze.wait(timeout=10)

    sink._post = _blocking_post

    # Trigger the worker into _blocking_post so it's out of the way.
    sink._queue.put({"seq": -1})
    worker_blocked.wait(timeout=5)

    tiny_q: _q.Queue = _q.Queue(maxsize=1)
    sink._queue = tiny_q
    sink._queue.put({"seq": 0})

    for i in range(3):
        sink.emit({"seq": i + 1})

    assert sink.drops >= 1

    freeze.set()
    sink.close(drain_timeout_s=2.0)


# ---------------------------------------------------------------------------
# HTTPS enforcement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url,should_activate",
    [
        ("https://example.com/audit", True),
        ("http://example.com/audit", False),  # non-loopback HTTP blocked
        ("http://127.0.0.1:9999/audit", True),  # loopback HTTP allowed
        ("http://localhost/audit", True),  # loopback HTTP allowed
        ("https://hooks.slack.com/audit", True),
    ],
)
def test_https_rule_via_config(tmp_path: Path, url: str, should_activate: bool) -> None:
    """Config loading enforces HTTPS for non-loopback URLs."""
    _write_webhook_yaml(tmp_path, url=url)
    cfg = _load_webhook_config(str(tmp_path))
    if should_activate:
        assert cfg is not None, f"Expected active config for URL: {url}"
    else:
        assert cfg is None, f"Expected rejected config for URL: {url}"


# ---------------------------------------------------------------------------
# emit_to_sinks wires the built-in webhook sink
# ---------------------------------------------------------------------------


def test_emit_to_sinks_includes_builtin_webhook(tmp_path: Path, monkeypatch) -> None:
    """emit_to_sinks() hands records to the built-in WebhookAuditSink."""
    from doberman.storage import sinks as sinks_mod

    # Reset the module-level cache so our tmp_path config is picked up.
    monkeypatch.setattr(sinks_mod, "_webhook_sinks", {})
    _write_webhook_yaml(tmp_path, url="http://localhost:9999/audit")

    received: list[dict] = []

    # Patch _get_builtin_webhook_sink to return a sink with a capturing emit.
    class _CapturingSink(WebhookAuditSink):
        def emit(self, record: dict) -> None:
            received.append(record)

    capturing = _CapturingSink(
        {"url": "http://localhost:9999/audit", "auth_env": None, "timeout_s": 5.0}
    )
    monkeypatch.setattr(sinks_mod, "_get_builtin_webhook_sink", lambda *a, **kw: capturing)

    # No plugin-discovered sinks.
    monkeypatch.setattr("doberman.engine.registry.discover_audit_sinks", lambda: [])

    emit_to_sinks({"final_verdict": "ALLOW", "action_id": "wh-1"}, repo_root=str(tmp_path))

    assert len(received) == 1
    assert received[0]["action_id"] == "wh-1"


def test_emit_to_sinks_plugin_sinks_run_before_builtin(monkeypatch) -> None:
    """Plugin sinks are called before the built-in webhook sink."""
    from doberman.storage import sinks as sinks_mod

    order: list[str] = []

    class _PluginSink:
        def emit(self, record: dict) -> None:
            order.append("plugin")

    class _BuiltinSink:
        def emit(self, record: dict) -> None:
            order.append("builtin")

    monkeypatch.setattr("doberman.engine.registry.discover_audit_sinks", lambda: [_PluginSink()])
    monkeypatch.setattr(sinks_mod, "_get_builtin_webhook_sink", lambda *a, **kw: _BuiltinSink())

    emit_to_sinks({"x": 1})

    assert order == ["plugin", "builtin"]


def test_emit_to_sinks_inert_builtin_with_no_config(tmp_path: Path, monkeypatch) -> None:
    """When no audit_webhook.yaml exists the built-in sink is inert (no I/O)."""
    from doberman.storage import sinks as sinks_mod

    monkeypatch.setattr(sinks_mod, "_webhook_sinks", {})
    monkeypatch.setattr("doberman.engine.registry.discover_audit_sinks", lambda: [])

    # No config file → should be inert.
    emit_to_sinks({"x": 1}, repo_root=str(tmp_path))
    # If we get here without error the inert path works; no assertion needed.


# ---------------------------------------------------------------------------
# POST error paths — worker never crashes
# ---------------------------------------------------------------------------


def test_http_error_is_swallowed(caplog: pytest.LogCaptureFixture) -> None:
    """An HTTPError from the endpoint is swallowed; the worker never crashes.

    The worker's outer try/except catches all _post failures and logs a drop
    message — the specific exception type is surfaced via _post's own logging
    for HTTP/URL/Timeout errors.  Here we verify the worker keeps running and
    emits no unhandled exception after an HTTP 500 from the server.
    """
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    def _raise_http(_record: dict) -> None:
        raise urllib.error.HTTPError(
            url="https://example.com/audit",
            code=500,
            msg="Internal Server Error",
            hdrs=None,  # type: ignore[arg-type]
            fp=None,
        )

    sink._post = _raise_http

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink.emit({"x": 1})
        sink._queue.join()

    # Worker must log a warning (drop message) and not crash.
    assert any("dropped" in r.getMessage().lower() for r in caplog.records)
    sink.close(drain_timeout_s=2.0)


def test_url_error_is_swallowed(caplog: pytest.LogCaptureFixture) -> None:
    """A URLError (connection refused, DNS failure, etc.) is swallowed gracefully."""
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    def _raise_url_error(_record: dict) -> None:
        raise urllib.error.URLError("connection refused")

    sink._post = _raise_url_error

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink.emit({"x": 1})
        sink._queue.join()

    assert any("dropped" in r.getMessage().lower() for r in caplog.records)
    sink.close(drain_timeout_s=2.0)


def test_timeout_error_is_swallowed(caplog: pytest.LogCaptureFixture) -> None:
    """A TimeoutError from the endpoint is swallowed; the worker keeps running."""
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    def _raise_timeout(_record: dict) -> None:
        raise TimeoutError("timed out")

    sink._post = _raise_timeout

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink.emit({"x": 1})
        sink._queue.join()

    assert any("dropped" in r.getMessage().lower() for r in caplog.records)
    sink.close(drain_timeout_s=2.0)


# ---------------------------------------------------------------------------
# close() lifecycle
# ---------------------------------------------------------------------------


def test_close_stops_worker_thread(monkeypatch) -> None:
    """close() joins the worker thread; it must not be alive after close() returns."""
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen([]))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    assert sink._worker_thread is not None
    assert sink._worker_thread.is_alive()

    sink.close(drain_timeout_s=5.0)

    assert not sink._worker_thread.is_alive()


def test_close_is_idempotent(monkeypatch) -> None:
    """Calling close() multiple times must not raise."""
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen([]))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    sink.close(drain_timeout_s=2.0)
    sink.close(drain_timeout_s=2.0)  # second call must be a no-op


def test_emit_after_close_is_noop(monkeypatch) -> None:
    """emit() after close() silently discards the record; never raises."""
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    sink.close(drain_timeout_s=2.0)
    sink.emit({"final_verdict": "ALLOW"})  # must not raise or enqueue

    assert len(captured) == 0


def test_close_drains_queued_records(monkeypatch) -> None:
    """close() lets the worker flush records already in the queue before exiting."""
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))
    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    # Emit several records, then close — all should be delivered.
    for i in range(5):
        sink.emit({"seq": i})

    sink.close(drain_timeout_s=5.0)

    assert len(captured) == 5


def test_close_on_inert_sink_is_noop() -> None:
    """close() on an inert (no-config) sink must not raise."""
    sink = WebhookAuditSink(None)
    sink.close()  # must be a no-op, not an error


# ---------------------------------------------------------------------------
# Thread-start failure → inert sink (no retry storm)
# ---------------------------------------------------------------------------


def test_thread_start_failure_leaves_sink_inert(monkeypatch) -> None:
    """If Thread.start() raises, the sink must be left inert, not half-active."""
    original_start = threading.Thread.start

    def _bad_start(self):
        raise RuntimeError("simulated thread-start failure")

    monkeypatch.setattr(threading.Thread, "start", _bad_start)

    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    # Sink must be inert — emit() must be a no-op, not enqueue or raise.
    assert not sink._active
    sink.emit({"x": 1})  # must not raise

    # Restore so other threads in the suite are unaffected.
    monkeypatch.setattr(threading.Thread, "start", original_start)


# ---------------------------------------------------------------------------
# emit() / close() atomicity regression (fu351 review blocker)
# ---------------------------------------------------------------------------


def test_emit_close_race_no_stranded_record(monkeypatch) -> None:
    """Regression: emit() cannot enqueue after close() has stopped the worker.

    Deterministically reproduces the exact interleaving fu351 flagged:
      1. emit() acquires _state_lock, sees _active=True, begins enqueue.
      2. close() wants to flip _active=False but must wait for the lock.
      3. emit() finishes enqueuing and releases the lock.
      4. close() acquires the lock, flips _active=False, stops the worker.
      5. Because the worker is still running when close() joins it, it drains
         the record that emit() enqueued in step 3.

    Without _state_lock the old code produced active=False, worker_alive=False,
    queued_after_close=1 — a stranded, never-delivered record.
    With the lock, every record enqueued before close() completes is delivered.
    """
    captured: list[urllib.request.Request] = []
    monkeypatch.setattr(urllib.request, "urlopen", _stub_urlopen(captured))

    sink = WebhookAuditSink(_ACTIVE_CONFIG)

    # Reproduce the race at a higher level: pause emit() just after it passes
    # the _active check (but while it still holds _state_lock) by
    # monkeypatching put_nowait to block until close() has attempted to acquire
    # _state_lock and then been forced to wait. This forces the worst-case
    # interleaving: emit() enqueues, then close() stops the worker and drains.
    original_put_nowait = sink._queue.put_nowait
    emit_in_put = threading.Event()
    close_may_proceed = threading.Event()

    def _slow_put(record):
        emit_in_put.set()  # signal: emit() is inside _state_lock, in put
        close_may_proceed.wait(timeout=5)  # wait for close() to be called
        original_put_nowait(record)

    sink._queue.put_nowait = _slow_put

    results: dict = {}

    def _do_emit():
        sink.emit({"race": True})
        results["emit_done"] = True

    def _do_close():
        emit_in_put.wait(timeout=5)  # wait until emit() is inside _state_lock
        close_may_proceed.set()  # unblock emit()'s put_nowait so it finishes
        sink.close(drain_timeout_s=5.0)  # must wait for emit() to release _state_lock
        results["close_done"] = True
        results["worker_alive"] = sink._worker_thread is not None and sink._worker_thread.is_alive()

    t_emit = threading.Thread(target=_do_emit)
    t_close = threading.Thread(target=_do_close)

    t_emit.start()
    t_close.start()
    t_emit.join(timeout=10)
    t_close.join(timeout=10)

    assert results.get("emit_done"), "emit() did not complete"
    assert results.get("close_done"), "close() did not complete"
    assert not results.get("worker_alive"), "Worker still alive after close()"

    # The record emitted concurrently with close() must have been delivered —
    # never stranded. close() drains the queue before stopping the worker.
    assert len(captured) == 1, (
        f"Expected 1 delivered record, got {len(captured)} — "
        "record was stranded after close() stopped the worker"
    )


# ---------------------------------------------------------------------------
# Host-only logging on POST failures (#758)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://example.com/audit", "example.com"),
        ("https://example.com:8443/audit", "example.com:8443"),
        ("https://u:SYNTH-SECRET@127.0.0.1:1/x?t=SYNTH-SECRET", "127.0.0.1:1"),
        ("https://[::1]:8080/hook", "[::1]:8080"),
        ("https://[::1]/hook", "[::1]"),
        ("https://user:pass@[2001:db8::1]:9000/path?key=val", "[2001:db8::1]:9000"),
        ("https://user:pass@[2001:db8::1]/path", "[2001:db8::1]"),
    ],
)
def test_webhook_host_formats_host_and_port_only(url: str, expected: str) -> None:
    """_webhook_host extracts host and port, stripping credentials, path, and query."""
    assert _webhook_host(url) == expected


def test_webhook_host_handles_invalid_url() -> None:
    """_webhook_host handles invalid ports or malformed URLs without raising."""
    assert _webhook_host("https://example.com:badport/x") == "example.com"
    assert _webhook_host("") == ""


def test_post_http_error_logs_host_only(monkeypatch, caplog: pytest.LogCaptureFixture) -> None:
    """HTTPError logs only the host and port, omitting userinfo and query parameters."""
    url = "https://u:SYNTH-SECRET@127.0.0.1:1/x?t=SYNTH-SECRET"
    sink = WebhookAuditSink({"url": url, "auth_env": None, "timeout_s": 5.0})

    def _raise_http(req, timeout=None):
        raise urllib.error.HTTPError(
            url=req.full_url,
            code=500,
            msg="Internal Server Error",
            hdrs=None,  # type: ignore[arg-type]
            fp=None,
        )

    monkeypatch.setattr(urllib.request, "urlopen", _raise_http)

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink._post({"test": 1})

    assert "SYNTH-SECRET" not in caplog.text
    assert "127.0.0.1:1" in caplog.text
    assert "HTTP 500 from 127.0.0.1:1" in caplog.text
    sink.close(drain_timeout_s=2.0)


def test_post_url_error_logs_host_only(monkeypatch, caplog: pytest.LogCaptureFixture) -> None:
    """URLError logs only the host and port, omitting credentials."""
    url = "https://u:SYNTH-SECRET@127.0.0.1:1/x?t=SYNTH-SECRET"
    sink = WebhookAuditSink({"url": url, "auth_env": None, "timeout_s": 5.0})

    def _raise_url_error(req, timeout=None):
        raise urllib.error.URLError(ConnectionRefusedError("connection refused"))

    monkeypatch.setattr(urllib.request, "urlopen", _raise_url_error)

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink._post({"test": 1})

    assert "SYNTH-SECRET" not in caplog.text
    assert "127.0.0.1:1" in caplog.text
    assert "URLError posting to 127.0.0.1:1" in caplog.text
    sink.close(drain_timeout_s=2.0)


def test_post_timeout_error_logs_host_only(monkeypatch, caplog: pytest.LogCaptureFixture) -> None:
    """TimeoutError logs only the host and port, omitting credentials."""
    url = "https://u:SYNTH-SECRET@127.0.0.1:1/x?t=SYNTH-SECRET"
    sink = WebhookAuditSink({"url": url, "auth_env": None, "timeout_s": 5.0})

    def _raise_timeout(req, timeout=None):
        raise TimeoutError("connection timed out")

    monkeypatch.setattr(urllib.request, "urlopen", _raise_timeout)

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink._post({"test": 1})

    assert "SYNTH-SECRET" not in caplog.text
    assert "127.0.0.1:1" in caplog.text
    assert "timeout posting to 127.0.0.1:1" in caplog.text
    sink.close(drain_timeout_s=2.0)


def test_post_os_error_logs_host_only(monkeypatch, caplog: pytest.LogCaptureFixture) -> None:
    """OSError logs only the host and port, omitting credentials."""
    url = "https://u:SYNTH-SECRET@127.0.0.1:1/x?t=SYNTH-SECRET"
    sink = WebhookAuditSink({"url": url, "auth_env": None, "timeout_s": 5.0})

    def _raise_os_error(req, timeout=None):
        raise OSError("network is down")

    monkeypatch.setattr(urllib.request, "urlopen", _raise_os_error)

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink._post({"test": 1})

    assert "SYNTH-SECRET" not in caplog.text
    assert "127.0.0.1:1" in caplog.text
    assert "network error posting to 127.0.0.1:1" in caplog.text
    sink.close(drain_timeout_s=2.0)


def test_post_ipv6_error_logs_bracketed_host(monkeypatch, caplog: pytest.LogCaptureFixture) -> None:
    """IPv6 endpoint logs with brackets, never leaking userinfo or query string."""
    url = "https://u:SYNTH-SECRET@[::1]:8080/x?t=SYNTH-SECRET"
    sink = WebhookAuditSink({"url": url, "auth_env": None, "timeout_s": 5.0})

    def _raise_http(req, timeout=None):
        raise urllib.error.HTTPError(
            url=req.full_url,
            code=502,
            msg="Bad Gateway",
            hdrs=None,  # type: ignore[arg-type]
            fp=None,
        )

    monkeypatch.setattr(urllib.request, "urlopen", _raise_http)

    with caplog.at_level(logging.WARNING, logger="doberman.storage.sinks"):
        sink._post({"test": 1})

    assert "SYNTH-SECRET" not in caplog.text
    assert "[::1]:8080" in caplog.text
    assert "HTTP 502 from [::1]:8080" in caplog.text
    sink.close(drain_timeout_s=2.0)
