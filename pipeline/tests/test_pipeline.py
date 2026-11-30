import csv
import json
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from threatpulse.cache import Cache
from threatpulse.http import FetchError
from threatpulse.sources import IOC_SOURCES, KEV

import feeds
from analytics import GoatCounter, published_paths
from feeds import Snapshot
from publishing import Store, draft_batch, flush, inbox
from telegram import Telegram, TelegramError


def event(num, action, slug, chat=7):
    return dict(update_id=num, callback_query=dict(
        id=f"callback-{num}", data=f"{action}:{slug}",
        message=dict(message_id=11, chat=dict(id=chat)),
    ))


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
