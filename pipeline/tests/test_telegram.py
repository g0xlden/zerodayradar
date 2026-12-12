import io
import json
from datetime import date
from unittest.mock import Mock, call
from urllib.error import HTTPError, URLError

import pytest

import run
import telegram
from publishing import Store
from telegram import Telegram, TelegramError


TOKEN = "test-private-bot-token"
URL = f"https://api.telegram.org/bot{TOKEN}/getUpdates"


def http_error(status, description, **parameters):
    body = json.dumps(dict(ok=False, description=description, parameters=parameters)).encode()
    return HTTPError(URL, status, URL, {}, io.BytesIO(body))


@pytest.mark.parametrize(("error", "diagnostic"), [
    (URLError(TimeoutError(URL)), "getUpdates TimeoutError [transient]"),
    (ConnectionResetError(URL), "getUpdates ConnectionResetError [transient]"),
    (http_error(503, "Service Unavailable"), "getUpdates HTTP 503: Service Unavailable [transient]"),
    (http_error(409, "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running"),
     "getUpdates HTTP 409: Conflict: terminated by other getUpdates request; make sure that only one bot instance is running [conflict]"),
])
def test_getupdates_retries_and_logs_safe_diagnostics(monkeypatch, capsys, error, diagnostic):
    request = Mock(side_effect=[error, io.BytesIO(b'{"ok":true,"result":[]}')])
    sleep = Mock()
    monkeypatch.setattr(telegram, "urlopen", request)
    monkeypatch.setattr(telegram.time, "sleep", sleep)
    assert Telegram(TOKEN, 7).updates(19) == []
    assert request.call_count == 2
    assert all(json.loads(attempt.args[0].data)["offset"] == 19 for attempt in request.call_args_list)
    assert sleep.call_args_list == [call(2)]
    output = capsys.readouterr().err
    assert diagnostic in output
    assert TOKEN not in output and "https://" not in output


@pytest.mark.parametrize(("retry_after", "delay"), [(8, 8), (120, 30)])
def test_getupdates_uses_capped_retry_after(monkeypatch, retry_after, delay):
    request = Mock(side_effect=[
        http_error(429, f"Too Many Requests: retry after {retry_after}", retry_after=retry_after)
        for _ in range(3)
    ])
    sleep = Mock()
    monkeypatch.setattr(telegram, "urlopen", request)
    monkeypatch.setattr(telegram.time, "sleep", sleep)
    with pytest.raises(TelegramError) as error:
        Telegram(TOKEN, 7).updates(0)
    assert request.call_count == 3 and sleep.call_args_list == [call(delay), call(delay)]
    assert error.value.status == 429 and error.value.retry_after == retry_after
    assert error.value.description == f"Too Many Requests: retry after {retry_after}"


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_permanent_failure_does_not_retry_or_log_response_text(monkeypatch, status):
    request = Mock(side_effect=http_error(status, f"Error for {URL}\n::error::untrusted"))
    monkeypatch.setattr(telegram, "urlopen", request)
    with pytest.raises(TelegramError) as error:
        Telegram(TOKEN, 7).updates(0)
    request.assert_called_once()
    assert error.value.category == "permanent"
    assert str(error.value) == f"getUpdates HTTP {status}: Telegram response details omitted [permanent]"
    assert error.value.__cause__ is None and error.value.__suppress_context__


def test_send_message_is_not_retried_after_ambiguous_network_failure(monkeypatch):
    request = Mock(side_effect=TimeoutError(URL))
    monkeypatch.setattr(telegram, "urlopen", request)
    with pytest.raises(TelegramError, match=r"sendMessage TimeoutError \[transient\]"):
        Telegram(TOKEN, 7).send("Draft")
    request.assert_called_once()


@pytest.fixture
def inbox_cli(monkeypatch, tmp_path, settings):
    monkeypatch.setattr(run, "ROOT", tmp_path)
    monkeypatch.setattr(run.Settings, "load", lambda: settings)
    monkeypatch.setattr(run.sys, "argv", ["run.py", "inbox"])
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "7")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.setattr(telegram.time, "sleep", Mock())
    store = Store(tmp_path)
    store.data.update(offset=19, last_update=str(date(2020, 1, 1)), deploy_pending=True,
                      outbox=[{"text": "Pending"}])
    store.save()
    return store


@pytest.mark.parametrize("status", [503, 409])
def test_inbox_defers_then_fails_on_fourth_poll_and_resets_after_success(
        monkeypatch, capsys, inbox_cli, status):
    store = inbox_cli
    original = store.data.copy()
    output = store.root / "output"
    assert run.POLL_FAILURES not in original
    request = Mock(side_effect=[http_error(status, "Service Unavailable") for _ in range(12)])
    monkeypatch.setattr(telegram, "urlopen", request)
    for failures in range(1, 5):
        assert run.main() == int(failures == 4)
        assert Store(store.root).data == {**original, run.POLL_FAILURES: failures}
        severity = "error" if failures == 4 else "warning"
        logs = capsys.readouterr().err
        assert f"::{severity}::getUpdates HTTP {status}" in logs
        assert f"consecutive inbox poll failures: {failures}" in logs
        assert TOKEN not in logs and "https://" not in logs
    assert request.call_count == 12
    assert output.read_text().splitlines() == ["inbox_deferred=true"] * 4
    assert all(json.loads(attempt.args[0].data)["offset"] == 0 for attempt in request.call_args_list)

    request.side_effect = None
    request.return_value = io.BytesIO(b'{"ok":true,"result":[]}')
    assert run.main() == 0
    assert Store(store.root).data == {**original, "offset": 0, run.POLL_FAILURES: 0}
    assert output.read_text().splitlines() == ["inbox_deferred=true"] * 4


def test_inbox_permanent_error_fails_without_writing_state(monkeypatch, capsys, inbox_cli):
    store = inbox_cli
    before = store.path.read_bytes()
    request = Mock(side_effect=http_error(401, "Unauthorized"))
    monkeypatch.setattr(telegram, "urlopen", request)
    assert run.main() == 1
    assert store.path.read_bytes() == before
    assert not (store.root / "output").exists()
    request.assert_called_once()
    assert capsys.readouterr().err.strip() == "getUpdates HTTP 401: Unauthorized [permanent]"
