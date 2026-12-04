import csv
import json
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from threatpulse.cache import Cache
from threatpulse.http import FetchError
from threatpulse.sources import IOC_SOURCES, KEV

import feeds
import publishing
import run
from analytics import GoatCounter, published_paths
from feeds import Snapshot
from generator import x_length
from news import Article, news_draft
from test_news import BODY
from publishing import Store, draft_batch, flush, inbox
from telegram import Telegram, TelegramError


def event(num, action, slug, chat=7):
    return dict(update_id=num, callback_query=dict(
        id=f"callback-{num}", data=f"{action}:{slug}",
        message=dict(message_id=11, chat=dict(id=chat)),
    ))


def test_daily_argentina_cap_persists_and_prioritizes_kev_alerts_then_news(tmp_path, cve, settings, day):
    store = Store(tmp_path)
    telegram = Mock(spec=Telegram)
    kev = dict(cve, id="CVE-2025-20000", description="Unlisted product contains an issue.", kev=True, cvss=2.0)
    additional = dict(cve, id="CVE-2025-20001")
    source = "https://www.bleepingcomputer.com/news/security/"
    items = [news_draft(Article("BleepingComputer", source + str(i), "Account protection", "A source."),
                        f"Protección de cuentas {i}", "El informe repasa medidas. También ofrece contexto.",
                        BODY, settings, day) for i in range(4)]
    collect_news = Mock(side_effect=lambda _, __, seen, limit:
                        ([draft for draft in items if draft.slug not in seen][:limit], []))
    local_day = day - timedelta(days=1)
    third = dict(cve, id="CVE-2025-20002")
    draft_batch(store, settings, Snapshot(cves=[cve, kev, third, additional]), day,
                local_day=local_day, news=collect_news)
    assert flush(store, telegram, settings, day, local_day=local_day)
    messages = [call.args[0] for call in telegram.send.call_args_list]
    assert [kev["id"], cve["id"], additional["id"]] == [
        message.splitlines()[0].split(": ")[-1] for message in messages[:3]
    ]
    assert [draft.title for draft in items[:3]] == [message.splitlines()[0] for message in messages[3:]]
    store = Store(tmp_path)
    assert store.data["daily_alert_deliveries"] == {str(local_day): 3}
    assert store.data["daily_news_deliveries"] == {str(local_day): 3}
    telegram.reset_mock()
    draft_batch(store, settings, Snapshot(cves=[third]), day, local_day=local_day, news=collect_news)
    assert flush(store, telegram, settings, day, local_day=local_day)
    telegram.send.assert_not_called()
    collect_news.assert_called_once()
    draft_batch(store, settings, Snapshot(cves=[third]), day, local_day=day, news=collect_news)
    assert flush(store, telegram, settings, day, local_day=day)
    assert third["id"] in telegram.send.call_args_list[0].args[0]
    assert items[3].title in telegram.send.call_args_list[1].args[0]


def test_sunday_radar_is_not_counted_or_blocked(tmp_path, cve, settings, day):
    sunday = day.replace(day=9)
    snapshot = Snapshot(cves=[dict(cve, id=f"CVE-2025-{12000 + i}", published=str(sunday)) for i in range(5)])
    store = Store(tmp_path)
    draft_batch(store, settings, snapshot, sunday)
    telegram = Mock(spec=Telegram)
    assert flush(store, telegram, settings, sunday)
    assert telegram.send.call_count == 4
    assert store.data["daily_alert_deliveries"] == {str(sunday): 3}
    assert sum(record["format"] == "radar" for record in store.data["records"].values()) == 1


def test_news_only_run_does_not_use_alert_capacity(tmp_path, cve, settings, day):
    telegram = Mock(spec=Telegram)
    items = [news_draft(Article("BleepingComputer", f"https://www.bleepingcomputer.com/news/security/{i}/",
                               "Account protection", "A source."), f"Protección de cuentas {i}",
                        "El informe repasa medidas. También ofrece contexto.", BODY, settings, day)
             for i in range(6)]
    collect_news = Mock(side_effect=lambda _, __, seen, limit:
                        ([draft for draft in items if draft.slug not in seen][:limit], []))
    store = Store(tmp_path)

    def slot(snapshot, expected):
        nonlocal store
        telegram.reset_mock()
        draft_batch(store, settings, snapshot, day, news=collect_news)
        assert flush(store, telegram, settings, day)
        assert telegram.send.call_count == expected
        store = Store(tmp_path)
        return [call.args[0] for call in telegram.send.call_args_list]

    morning = slot(Snapshot(), 3)
    assert [message.splitlines()[0] for message in morning] == [draft.title for draft in items[:3]]
    slot(Snapshot(), 0)
    collect_news.assert_called_once()
    kev = dict(cve, kev=True, cvss=2.0, published=str(day - timedelta(days=2)))
    assert cve["id"] in slot(Snapshot(cves=[kev]), 1)[0]
    assert store.data["daily_alert_deliveries"] == {str(day): 1}
    assert store.data["daily_news_deliveries"] == {str(day): 3}


def test_queued_news_obey_their_own_cap_and_do_not_preempt_an_alert(tmp_path, cve, settings, day):
    store = Store(tmp_path)
    prior = day - timedelta(days=1)
    news_items = [news_draft(Article("BleepingComputer", f"https://www.bleepingcomputer.com/news/security/{i}/",
                                    "Account protection", "A source."), f"Protección de cuentas {i}",
                             "El informe repasa medidas. También ofrece contexto.", BODY, settings, prior)
                  for i in range(4)]
    for draft in news_items:
        store.queue(draft, draft.title, prior)
    draft_batch(store, settings, Snapshot(cves=[dict(cve, kev=True)]), day)
    telegram = Mock(spec=Telegram)
    assert flush(store, telegram, settings, day)
    messages = [call.args[0] for call in telegram.send.call_args_list]
    assert cve["id"] in messages[0]
    assert messages[1:] == [draft.title for draft in news_items[:3]]
    assert store.data["daily_news_deliveries"] == {str(day): 3}
    assert [item["draft"] for item in store.data["outbox"]] == [news_items[3].slug]


def test_legacy_delivery_counters_migrate_without_resetting_caps(tmp_path, cve, settings, day):
    store = Store(tmp_path)
    prior = day - timedelta(days=1)
    store.data["daily_deliveries"] = {str(prior): 4, str(day): 4}
    store.data["daily_news_deliveries"] = {str(day): 2}
    rows = [dict(cve, id=f"CVE-2025-{12000 + i}") for i in range(2)]
    draft_batch(store, settings, Snapshot(cves=rows), day)
    telegram = Mock(spec=Telegram)
    assert flush(store, telegram, settings, day)
    telegram.send.assert_called_once()
    store = Store(tmp_path)
    assert "daily_deliveries" not in store.data
    assert store.data["daily_alert_deliveries"] == {str(prior): 4, str(day): 3}
    assert store.data["daily_news_deliveries"] == {str(day): 2}


@pytest.mark.parametrize("poll_day_offset", [0, 1])
def test_publication_dates_use_local_approval_time(monkeypatch, tmp_path, settings, day, poll_day_offset):
    store = Store(tmp_path)
    timestamps = [datetime.fromisoformat(f"{day}T{hour:02}:17:00-03:00") for hour in (21, 23)]
    clock = Mock(wraps=datetime)
    clock.now.side_effect = timestamps
    monkeypatch.setattr(publishing, "datetime", clock)
    telegram = Mock(spec=Telegram)
    telegram.chat_id = 7
    drafts = [news_draft(Article("BleepingComputer", f"https://www.bleepingcomputer.com/news/security/{i}/",
                                "Account protection", "A source."), f"Protección de cuentas {i}",
                         "El informe repasa medidas. También ofrece contexto.", BODY, settings, day) for i in range(2)]
    for draft in drafts:
        store.queue(draft, draft.title, day)
    telegram.updates.return_value = [event(i, "pub", draft.slug) for i, draft in enumerate(drafts, 1)]
    inbox(store, telegram, settings, day + timedelta(days=poll_day_offset))
    for draft, timestamp in zip(drafts, timestamps):
        text = (store.posts / f"{draft.slug}.md").read_text(encoding="utf-8")
        assert f"date: '{timestamp.isoformat()}'" in text
    with store.log.open(newline="", encoding="utf-8") as handle:
        assert [row["date"] for row in csv.DictReader(handle)] == [str(day), str(day)]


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
def test_decision_persists_offset_and_is_idempotent(monkeypatch, tmp_path, cve, settings, day, action):
    clock = Mock(wraps=datetime)
    clock.now.return_value = datetime.fromisoformat(f"{day}T08:17:00-03:00")
    monkeypatch.setattr(publishing, "datetime", clock)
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


@pytest.mark.parametrize(("kev", "status"), [
    (True, "En CISA KEV."),
    (False, "No figura en CISA KEV."),
    (None, "CISA KEV: sin datos."),
])
def test_x_overflow_links_to_reviewed_mitigation_without_implying_a_patch(tmp_path, cve, settings, day, kev, status):
    action = (
        "Habiliten la administración remota, pero solo desde la red privada de confianza, "
        "después de verificar las reglas de acceso para cada equipo y confirmar con el equipo "
        "responsable que las restricciones para la administración desde redes externas están activas. "
        "El fabricante no ha publicado un parche."
    )
    settings.allowed_hosts.add("www.cisco.com")
    settings.remediations[cve["id"]] = {"action": action, "url": "https://www.cisco.com/advisory"}
    store = Store(tmp_path)
    telegram = Mock(spec=Telegram)
    telegram.chat_id = 7
    slug = cve["id"].lower()
    draft_batch(store, settings, Snapshot(cves=[dict(cve, kev=kev)]), day)
    telegram.updates.return_value = [event(1, "pubx", slug)]
    inbox(store, telegram, settings, day)

    assert store.data["records"][slug]["status"] == "published"
    assert store.data["deploy_pending"]
    assert (store.posts / f"{slug}.md").read_text(encoding="utf-8").strip().endswith(action)
    store.data["deploy_pending"] = False
    assert flush(store, telegram, settings, day)
    reply = telegram.send.call_args.args[0]
    intent = next(line for line in reply.splitlines() if line.startswith("https://x.com/intent/post?"))
    copy = parse_qs(urlsplit(intent).query)["text"][0]
    head, kev_status, preview, link = copy.split("\n\n")
    assert head.startswith("ALERTA | Cisco:")
    assert kev_status == status
    assert preview == "Qué hacer: revisen las medidas en el post."
    assert "Habiliten la administración" not in copy
    assert link == settings.post_url(slug, "x")
    assert x_length(copy) <= 280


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
