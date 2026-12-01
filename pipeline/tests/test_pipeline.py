import csv
import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from urllib.error import URLError

import pytest
from threatpulse.cache import Cache
from threatpulse.http import FetchError
from threatpulse.sources import IOC_SOURCES, KEV

import feeds
import publishing
import run
from analytics import GoatCounter, published_paths
from feeds import Snapshot
from publishing import Store, draft_batch, flush, flush_announcements, inbox, post_is_live
from telegram import Telegram, TelegramError


def event(num, action, slug, chat=7):
    return dict(update_id=num, callback_query=dict(
        id=f"callback-{num}", data=f"{action}:{slug}",
        message=dict(message_id=11, chat=dict(id=chat)),
    ))


def test_manual_cve_uses_normal_queue_and_buttons(tmp_path, cve, settings, day):
    store = Store(tmp_path)
    target = dict(cve, published="2025-02-28", cvss=6.0, kev=False)
    other = dict(cve, id="CVE-2025-54321")
    snapshot = Snapshot(cves=[other, target])
    sunday = day.replace(day=9)
    draft_batch(store, settings, snapshot, sunday, cve=target["id"])
    slug = target["id"].lower()
    assert list(store.data["records"]) == [slug]
    telegram = Mock(spec=Telegram)
    telegram.chat_id = 7
    assert flush(store, telegram, settings, sunday)
    buttons = telegram.send.call_args.kwargs["reply_markup"]["inline_keyboard"][0]
    assert [button["text"] for button in buttons] == ["Publicar", "Publicar + X", "Descartar"]
    draft_batch(store, settings, snapshot, sunday, cve=target["id"])
    assert store.data["outbox"] == []
    telegram.updates.return_value = [event(1, "dis", slug)]
    inbox(store, telegram, settings, sunday)
    assert flush(store, telegram, settings, sunday)
    draft_batch(store, settings, snapshot, sunday, cve=target["id"])
    assert store.data["records"][slug]["status"] == "discarded"
    assert store.data["outbox"] == []


def test_manual_cve_cli_uses_extended_lookback(monkeypatch, tmp_path, cve, settings):
    collect = Mock(return_value=Snapshot(cves=[cve]))
    monkeypatch.setattr(run, "collect", collect)
    monkeypatch.setattr(run, "ROOT", tmp_path)
    monkeypatch.setattr(run.Settings, "load", lambda: settings)
    monkeypatch.setattr(run.sys, "argv", ["run.py", "draft", "--cve", cve["id"].lower()])
    assert run.main() == 0
    collect.assert_called_once_with(30)
    assert Store(tmp_path).draft_path(cve["id"].lower()).is_file()


@pytest.mark.parametrize(("command", "identifier"), [("inbox", "CVE-2025-12345"), ("draft", "invalid")])
def test_manual_cve_cli_rejects_wrong_command_or_invalid_id(monkeypatch, command, identifier):
    monkeypatch.setattr(run.sys, "argv", ["run.py", command, "--cve", identifier])
    with pytest.raises(SystemExit) as error:
        run.main()
    assert error.value.code == 2


@pytest.mark.parametrize("action", ["pub", "pubx", "dis"])
def test_decision_persists_offset_and_is_idempotent(tmp_path, cve, settings, day, action):
    store = Store(tmp_path)
    telegram = Mock(spec=Telegram)
    telegram.chat_id = 7
    snapshot = Snapshot(cves=[cve])
    draft_batch(store, settings, snapshot, day)
    store.save()
    slug = cve["id"].lower()
    assert flush(store, telegram, settings, day)
    buttons = telegram.send.call_args.kwargs["reply_markup"]["inline_keyboard"][0]
    assert [item["text"] for item in buttons] == ["Publicar", "Publicar + X", "Descartar"]
    assert all(len(button["callback_data"].encode()) <= 64 for button in buttons)
    telegram.updates.return_value = [event(44, action, slug), event(43, "dis", slug, chat=8)]
    inbox(store, telegram, settings, day)
    store.save()
    store = Store(tmp_path)
    assert store.data["offset"] == 45
    assert not store.draft_path(slug).exists()
    telegram.updates.return_value = [event(44, action, slug), event(45, action, slug)]
    inbox(store, telegram, settings, day)
    telegram.updates.assert_called_with(45)
    draft_batch(store, settings, snapshot, day)
    assert not store.draft_path(slug).exists()
    if action == "dis":
        assert store.data["records"][slug]["status"] == "discarded"
        assert not store.log.exists()
        assert not store.data["deploy_pending"]
    else:
        assert store.data["records"][slug]["status"] == "published"
        assert store.data["deploy_pending"]
        assert (store.posts / f"{slug}.md").is_file()
        with store.log.open(newline="", encoding="utf-8") as handle:
            assert list(csv.DictReader(handle)) == [
                dict(date=str(day), format="alerta", cves=cve["id"], vendors="Cisco",
                     channel="blog+x" if action == "pubx" else "blog")
            ]
        with pytest.raises(ValueError, match="deployment"):
            flush(store, telegram, settings, day)
        store.data["deploy_pending"] = False
    assert flush(store, telegram, settings, day)
    reply = telegram.send.call_args.args[0]
    assert ("https://x.com/intent/post?" in reply) is (action == "pubx")
    assert ("utm_source=telegram" in reply) is (action != "dis")
    assert not Store(tmp_path).data["outbox"]
    assert len(Store(tmp_path).data.get("announcements", [])) == (0 if action == "dis" else 1)


def test_public_announcement_waits_for_live_post(tmp_path, cve, settings, day, monkeypatch):
    settings.blog_base_url = "https://blog.example.org/custom/"
    store = Store(tmp_path)
    telegram = Mock(spec=Telegram)
    telegram.chat_id = 7
    draft_batch(store, settings, Snapshot(cves=[cve]), day)
    slug = cve["id"].lower()
    telegram.updates.return_value = [event(1, "pubx", slug)]
    inbox(store, telegram, settings, day)
    store.save()
    store = Store(tmp_path)
    live = Mock(return_value=False)
    monkeypatch.setattr(publishing, "post_is_live", live)

    flush_announcements(store, telegram, settings, "@canal")
    live.assert_not_called()
    telegram.send_announcement.assert_not_called()

    store.data["deploy_pending"] = False
    assert flush(store, telegram, settings, day)
    url = f"https://blog.example.org/custom/posts/{slug}/"
    flush_announcements(store, telegram, settings, "@canal")
    live.assert_called_once_with(url)
    telegram.send_announcement.assert_not_called()
    assert Store(tmp_path).data["announcements"]

    live.return_value = True
    flush_announcements(Store(tmp_path), telegram, settings, "@canal")
    telegram.send_announcement.assert_called_once_with(
        "@canal", f"Alerta | Cisco: {cve['id']}\nCVE: {cve['id']}\n{url}",
    )
    flush_announcements(Store(tmp_path), telegram, settings, "@canal")
    assert telegram.send_announcement.call_count == 1


@pytest.mark.parametrize(
    ("channel_id", "title", "cves", "send"),
    [
        ("", "Radar semanal", ["CVE-2025-12345"], False),
        ("@canal", "Indicador en 192.0.2.1", ["CVE-2025-12345"], False),
        ("@canal", "Fuente https://nvd.nist.gov/", ["CVE-2025-12345"], False),
        ("@canal", "Radar semanal", ["CVE-2025-12345", "example.org"], False),
        ("-100123456", "Radar semanal", ["CVE-2025-12345", "CVE-2025-54321"], True),
        ("@canal", "Radar semanal", [], True),
    ],
)
def test_public_announcement_only_sends_safe_fields_and_retries(
    tmp_path, settings, monkeypatch, channel_id, title, cves, send,
):
    store = Store(tmp_path)
    slug = "radar-2025-s10"
    store.data["announcements"] = [dict(slug=slug, title=title, cves=cves)]
    live = Mock(return_value=True)
    monkeypatch.setattr(publishing, "post_is_live", live)
    telegram = Telegram("test-token", 7)
    telegram.call = Mock(side_effect=TelegramError("temporary"))

    flush_announcements(store, telegram, settings, channel_id)
    if send:
        assert Store(tmp_path).data["announcements"]
        telegram.call.reset_mock(side_effect=True)
        flush_announcements(Store(tmp_path), telegram, settings, channel_id)
        cve_line = "CVE: " + ", ".join(cves) + "\n" if cves else ""
        telegram.call.assert_called_once_with(
            "sendMessage", chat_id=int(channel_id) if channel_id.startswith("-") else channel_id,
            text=f"{title}\n{cve_line}{settings.post_url(slug)}",
            link_preview_options={"is_disabled": True},
        )
    else:
        live.assert_not_called()
        telegram.call.assert_not_called()
    assert "announcements" not in Store(tmp_path).data


def test_public_announcement_rejects_private_destination():
    telegram = Telegram("test-token", -100123456)
    telegram.call = Mock()
    for channel_id in ("7", "-100123456"):
        with pytest.raises(TelegramError):
            telegram.send_announcement(channel_id, "Aviso")
    telegram.call.assert_not_called()


@pytest.mark.parametrize(
    ("status", "final_url", "expected"),
    [
        (200, "https://blog.example.org/posts/alert/", True),
        (200, "https://blog.example.org/", True),
        (200, "https://canonical.example.org/posts/alert/", True),
        (404, "https://blog.example.org/posts/alert/", False),
        (None, None, False),
    ],
)
def test_live_post_probe_requires_final_200(monkeypatch, status, final_url, expected):
    base = "https://blog.example.org"
    request = MagicMock(side_effect=URLError("not reachable") if status is None else None)
    response = request.return_value.__enter__.return_value
    response.status = status
    response.geturl.return_value = final_url
    monkeypatch.setattr(publishing, "urlopen", request)
    assert post_is_live(f"{base}/posts/alert/") is expected
    assert request.call_args.args[0].get_method() == "HEAD"


def test_outbox_retries_and_radar_footer_is_not_persisted(tmp_path, settings, day):
    day = day.replace(day=9)
    store = Store(tmp_path)
    draft_batch(store, settings, Snapshot(), day)
    assert "Métricas" not in json.dumps(store.data)
    telegram = Mock(spec=Telegram)
    telegram.send.side_effect = TelegramError("temporary")
    assert not flush(store, telegram, settings, day)
    telegram.send.side_effect = None
    assert flush(Store(tmp_path), telegram, settings, day)
    message = telegram.send.call_args.args[0]
    assert message.count("sin datos") >= 4
    assert "Aprobación en Telegram: sin datos" in message


def test_radar_intervals_cover_cves_between_sunday_runs(tmp_path, cve, settings, day):
    sunday = day.replace(day=9)
    following_sunday = sunday + timedelta(days=7)
    late_cve = dict(cve, published=f"{sunday}T18:00:00")
    store = Store(tmp_path)
    draft_batch(store, settings, Snapshot(), sunday)
    draft_batch(store, settings, Snapshot(cves=[late_cve]), sunday)
    first = json.loads(store.draft_path("radar-2025-s10").read_text(encoding="utf-8"))
    assert first["cves"] == []
    draft_batch(store, settings, Snapshot(cves=[late_cve]), following_sunday)
    following = json.loads(store.draft_path("radar-2025-s11").read_text(encoding="utf-8"))
    assert following["cves"] == [late_cve["id"]]


def test_unavailable_source_does_not_block_remaining_sources(monkeypatch, cve, settings, day, tmp_path):
    unavailable = IOC_SOURCES[0]
    sample = SimpleNamespace(ips={"192.0.2.2"}, domains=set(), urls=set(), networks=[])

    def mock_read(self, source):
        if source == unavailable:
            raise FetchError("Unavailable")
        return sample

    def mock_report(cache, command, *args):
        if command == "update":
            return {"sources": [{"source": unavailable.name, "error": "unavailable"}]}
        assert args == ("--days", "3")
        return {"cves": [cve], "kev_status": "unavailable"}

    monkeypatch.setattr(Cache, "read", mock_read)
    monkeypatch.setattr(feeds, "report", mock_report)
    snapshot = feeds.collect(3)
    assert snapshot.kev is None
    assert snapshot.cves == [cve]
    assert snapshot.counts["OpenPhish"] == 1
    assert unavailable.name not in snapshot.counts
    store = Store(tmp_path)
    draft_batch(store, settings, snapshot, day)
    telegram = Mock(spec=Telegram)
    assert flush(store, telegram, settings, day)
    messages = [item.args[0] for item in telegram.send.call_args_list]
    assert unavailable.name in messages[0] and KEV.name in messages[0]
    assert cve["id"] in messages[1]
    assert "192.0.2.2" not in " ".join(messages)


def test_goatcounter_reads_paths_locations_and_campaign_sources(monkeypatch, day):
    def get(endpoint, start, end, **params):
        if endpoint == "hits":
            assert params["include_paths"] == ["/posts/a/"]
            return {"hits": [{"path": "/posts/a/", "count": 3}]}
        if endpoint == "total":
            return {"total_utc": 4}
        rows = {
            "locations": [{"id": "MX", "count": 3}, {"id": "US", "count": 1}],
            "campaigns": [{"id": "1", "name": "a"}],
            "campaigns/1": [{"name": "x", "count": 2}, {"name": "telegram", "count": 1}],
        }
        return {"stats": rows[endpoint], "more": False}

    goat = GoatCounter("example", "unused")
    monkeypatch.setattr(goat, "get", get)
    visits, latam, utm = goat.metrics(day - timedelta(days=6), day, {"/posts/a/": ("a", "alerta")})
    assert "a: 3" in visits and "alerta: 3" in visits
    assert latam == "75%"
    assert utm == "X: 2; Telegram: 1"


def test_analytics_includes_editorial_posts(tmp_path, settings):
    assert published_paths(tmp_path, settings) == {}
    (tmp_path / "manual.md").write_text("---\nformat: analisis\n---\n\nTexto", encoding="utf-8")
    (tmp_path / "invalid.md").write_text("No frontmatter", encoding="utf-8")
    assert published_paths(tmp_path, settings) == {
        "/zerodayradar/posts/manual/": ("manual", "analisis"),
    }
