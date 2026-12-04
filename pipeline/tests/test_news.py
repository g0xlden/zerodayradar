import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from urllib.error import HTTPError

import pytest
import yaml

import news
from feeds import Snapshot
from generator import x_length
from iocs import UnsafeContent, validate
from publishing import Store, draft_batch, flush, inbox
from telegram import Telegram

TITLE = "Protección adicional para las cuentas"
SUMMARY = "El informe distingue dos formas de proteger una cuenta. Recomienda verificar los accesos."


@pytest.fixture
def article():
    return news.Article("BleepingComputer", "https://www.bleepingcomputer.com/news/security/accounts/",
                        "Protecting accounts", "Investigators describe how to secure accounts with hardware keys.")


def test_rss_filters_dates_and_links_and_parses_text(monkeypatch, settings, day):
    def entry(date, link):
        return f"""<item><title>Security &amp; privacy</title>
        <description><![CDATA[<p>Read this <a href="https://example.net">report</a>.</p>]]></description>
        <link>{link}</link><pubDate>{date}</pubDate></item>"""

    date = "Wed, 05 Mar 2025 23:00:00 GMT"
    page = "<rss><channel>" + "".join([
        entry(date, "https://www.bleepingcomputer.com/news/security/accounts/?tracking=1"),
        entry(date, "https://example.net/article/"),
        entry("Mon, 03 Mar 2025 10:00:00 GMT", "https://www.bleepingcomputer.com/news/security/old/"),
        entry("invalid", "https://www.bleepingcomputer.com/news/security/undated/"),
    ]) + "</channel></rss>"
    monkeypatch.setattr(news, "read", Mock(return_value=page.encode()))
    outlet = "BleepingComputer"
    [(_, result)] = news.feed_articles(outlet, settings.news["feeds"][outlet], news.article_host(settings, outlet),
                                       day - timedelta(days=1), day)
    assert result.url == "https://www.bleepingcomputer.com/news/security/accounts/"
    assert result.title == "Security & privacy"
    assert result.snippet.split() == ["Read", "this", "report", "."]


def test_the_hacker_news_feed_host_is_not_the_article_host(monkeypatch, settings, day):
    outlet = "The Hacker News"
    article_url = "https://thehackernews.com/2025/03/account-protection.html"
    page = f"""<rss><channel><item>
    <title>Account safeguards</title><description>New guidance was published this week.</description>
    <link>{article_url}</link><pubDate>Wed, 05 Mar 2025 23:00:00 GMT</pubDate>
    </item></channel></rss>"""
    read = Mock(return_value=page.encode())
    monkeypatch.setattr(news, "read", read)
    feed_url = settings.news["feeds"][outlet]
    host = news.article_host(settings, outlet)
    [(_, article)] = news.feed_articles(outlet, feed_url, host, day, day)
    assert read.call_args.args[0].full_url == "https://feeds.feedburner.com/TheHackersNews"
    draft = news.news_draft(article, TITLE, SUMMARY, settings, day)
    assert draft.sources == [dict(name=outlet, url=article_url)]
    assert "feeds.feedburner.com" not in settings.trusted_hosts
    for unsafe in (article_url.replace("account-protection", "bad.example"), article_url + "?url=bad.example"):
        with pytest.raises(UnsafeContent):
            validate(unsafe, settings.trusted_hosts)


def test_news_model_request_and_publication(monkeypatch, tmp_path, day, settings, article):
    published = datetime.combine(day, datetime.min.time(), UTC)
    monkeypatch.setattr(news, "feed_articles", lambda outlet, *_: [(published, article)]
                        if outlet == article.outlet else [])
    monkeypatch.setenv("GH_TOKEN", "dummy-token")
    summary_json = json.dumps(dict(title=TITLE, summary=SUMMARY))
    output = json.dumps({"choices": [{"message": {"content": summary_json}}]}).encode()
    read = Mock(return_value=output)
    monkeypatch.setattr(news, "read", read)
    store = Store(tmp_path)
    draft_batch(store, settings, Snapshot(), day, news=news.news_candidates)
    request, _ = read.call_args.args
    assert request.full_url == news.MODELS_URL
    assert request.get_header("Accept") == "application/vnd.github+json"
    assert request.get_header("X-github-api-version") == "2022-11-28"
    assert request.get_header("User-agent") == "ZeroDayRadar"
    payload = json.loads(request.data)
    assert payload["model"] == settings.news["model"]
    assert json.loads(payload["messages"][1]["content"])["snippet"] == article.snippet
    telegram = Mock(spec=Telegram)
    telegram.chat_id = 7
    assert flush(store, telegram, settings, day)
    assert [button["text"] for button in telegram.send.call_args.kwargs["reply_markup"]["inline_keyboard"][0]] == [
        "Publicar", "Publicar + X", "Descartar",
    ]
    telegram.updates.return_value = [dict(update_id=1, callback_query=dict(
        id="news-callback", data=f"pubx:{article.slug}", message=dict(message_id=4, chat=dict(id=7)),
    ))]
    inbox(store, telegram, settings, day)
    text = (store.posts / f"{article.slug}.md").read_text()
    validate(text, settings.trusted_hosts)
    _, frontmatter, body = text.split("---", 2)
    assert yaml.safe_load(frontmatter)["sources"] == [dict(name=article.outlet, url=article.url)]
    assert yaml.safe_load(frontmatter)["summary"] == SUMMARY
    assert article.url not in body and article.snippet not in text
    assert store.data["records"][article.slug]["status"] == "published"
    assert store.data["deploy_pending"]
    draft = news.news_draft(article, TITLE, SUMMARY, settings, day)
    assert x_length(draft.x_text) <= 280
    assert "utm_source=x" in draft.x_text


@pytest.mark.parametrize("summary", [
    "Investigators describe how to secure accounts with hardware keys. Otra frase.",
    "Se detectó la dirección 192.0.2.42. No se conocen más datos.",
    "Se menciona bad.example. No se conocen más datos.",
    "Se publicó https://www.bleepingcomputer.com/news/security/example/. El caso sigue abierto.",
])
def test_news_blocks_verbatim_and_indicators(summary, article, settings, day):
    with pytest.raises(UnsafeContent):
        news.news_draft(article, TITLE, summary, settings, day)


@pytest.mark.parametrize(("body", "error", "reason"), [
    (None, None, "ModelTokenUnavailable"),
    (None, HTTPError(news.MODELS_URL, 403, "private response detail", None, None), "HTTP 403"),
    (None, OSError("private response detail"), "OSError"),
    (b"private response detail", None, "JSONDecodeError"),
    (b"", None, "JSONDecodeError"),
])
def test_models_failure_warns_without_blocking_alerts(
        monkeypatch, tmp_path, cve, settings, day, article, capsys, body, error, reason):
    published = datetime.combine(day, datetime.min.time(), UTC)
    monkeypatch.setattr(news, "feed_articles", lambda *_: [(published, article)])
    if body is None and error is None:
        monkeypatch.delenv("GH_TOKEN", raising=False)
    else:
        monkeypatch.setenv("GH_TOKEN", "private-model-token")
    monkeypatch.setattr(news, "read", Mock(return_value=body, side_effect=error))
    store = Store(tmp_path)
    draft_batch(store, settings, Snapshot(cves=[cve]), day, news=news.news_candidates)
    assert list(store.data["records"]) == [cve["id"].lower()]
    warning = store.data["outbox"][0]["text"]
    assert "GitHub Models no está disponible" in warning
    log = capsys.readouterr().err
    for output in (warning, log):
        assert f"({reason})." in output
        assert "private-model-token" not in output
        assert "private response detail" not in output


@pytest.fixture
def model_articles(monkeypatch, article, day):
    published = datetime.combine(day, datetime.min.time(), UTC)
    articles = [replace(article, url=f"{article.url}{index}/") for index in range(6)]
    monkeypatch.setattr(news, "feed_articles", lambda outlet, *_: [(published, a) for a in articles]
                        if outlet == article.outlet else [])
    return articles


def test_model_failure_keeps_drafts_and_does_not_mark_failed_article_seen(
        monkeypatch, settings, day, model_articles, capsys):
    success = (TITLE, SUMMARY)
    failure = HTTPError(news.MODELS_URL, 400, "private response detail", None, None)
    model = Mock(side_effect=[success, failure, success])
    monkeypatch.setattr(news, "model_summary", model)
    seen = set()
    drafts, warnings = news.news_candidates(settings, day, seen, 2)
    expected = [model_articles[i].slug for i in (0, 2)]
    assert [draft.slug for draft in drafts] == expected
    assert seen == set(expected)
    assert warnings == ["No se generó el resumen de una noticia con GitHub Models (HTTP 400)."]
    assert capsys.readouterr().err == warnings[0] + "\n"


@pytest.mark.parametrize(("failed_calls", "reasons"), [
    ([HTTPError(news.MODELS_URL, 429, "Rate limit", None, None)], "HTTP 429"),
    ([ValueError(), OSError(), ValueError()], "OSError, ValueError"),
])
def test_model_failure_cutoff_keeps_existing_draft(
        monkeypatch, settings, day, model_articles, failed_calls, reasons):
    model = Mock(side_effect=[(TITLE, SUMMARY), *failed_calls, (TITLE, SUMMARY)])
    monkeypatch.setattr(news, "model_summary", model)
    seen = set()
    drafts, warnings = news.news_candidates(settings, day, seen, 2)
    assert [draft.slug for draft in drafts] == [model_articles[0].slug]
    assert seen == {model_articles[0].slug}
    assert model.call_count == 1 + len(failed_calls)
    assert len(warnings) == 1
    assert warnings[0].endswith(f"({reasons}).")


def test_successful_model_call_resets_failure_streak(monkeypatch, settings, day, model_articles):
    success = (TITLE, SUMMARY)
    model = Mock(side_effect=[ValueError(), ValueError(), success, ValueError(), ValueError(), success])
    monkeypatch.setattr(news, "model_summary", model)
    drafts, warnings = news.news_candidates(settings, day, set(), 2)
    assert [draft.slug for draft in drafts] == [model_articles[i].slug for i in (2, 5)]
    assert warnings == ["No se generaron los resúmenes de 4 noticias con GitHub Models (ValueError)."]


def test_unsafe_model_output_is_not_reported_as_model_failure(monkeypatch, settings, day, article):
    published = datetime.combine(day, datetime.min.time(), UTC)
    monkeypatch.setattr(news, "feed_articles", lambda *_: [(published, article)])
    monkeypatch.setattr(news, "model_summary", Mock(return_value=(TITLE, "Incompleto")))
    assert news.news_candidates(settings, day, set(), 1) == (
        [], ["Se omitió una noticia por la regla de contenido público seguro."],
    )


def test_news_skips_seen_or_empty_feeds(monkeypatch, article, settings, day):
    published = datetime.combine(day, datetime.min.time(), UTC)
    monkeypatch.setattr(news, "feed_articles", lambda outlet, *_: [(published, article)]
                        if outlet == article.outlet else [])
    model = Mock()
    monkeypatch.setattr(news, "model_summary", model)
    assert news.news_candidates(settings, day, {article.slug}, 1) == ([], [])
    assert news.news_candidates(settings, day, set(), 0) == ([], [])
    model.assert_not_called()
