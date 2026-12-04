import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http.client import IncompleteRead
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


@pytest.fixture(autouse=True)
def clear_gemini_api_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)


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
    read.assert_called_once()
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
    (None, IncompleteRead(b"private response detail", 100), "IncompleteRead"),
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
    assert "No se generaron noticias:" in warning
    log = capsys.readouterr().err
    for output in (warning, log):
        assert f"(GitHub Models {reason})." in output
        assert "private-model-token" not in output
        assert "private response detail" not in output


@pytest.fixture
def model_articles(monkeypatch, article, day):
    published = datetime.combine(day, datetime.min.time(), UTC)
    articles = [replace(article, url=f"{article.url}{index}/") for index in range(6)]
    monkeypatch.setattr(news, "feed_articles", lambda outlet, *_: [(published, a) for a in articles]
                        if outlet == article.outlet else [])
    return articles


def test_gemini_request_and_summary(monkeypatch, settings, day, model_articles):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    text = json.dumps(dict(title=TITLE, summary=SUMMARY))
    response = {"candidates": [{"content": {"parts": [{"text": text}]}}]}
    preferred, alternate, *_ = settings.news["gemini_models"]
    read = Mock(side_effect=[
        json.dumps({"models": [gemini_model_entry(alternate)], "nextPageToken": "next&token"}).encode(),
        json.dumps({"models": [gemini_model_entry(preferred)]}).encode(),
        json.dumps(response).encode(),
    ])
    monkeypatch.setattr(news, "read", read)
    drafts, warnings = news.news_candidates(settings, day, set(), 1)
    first, second, _ = [call.args[0] for call in read.call_args_list]
    assert first.get_method() == second.get_method() == "GET"
    assert first.full_url == f"{news.GEMINI_MODELS_URL}?pageSize=1000"
    assert second.full_url == f"{news.GEMINI_MODELS_URL}?pageSize=1000&pageToken=next%26token"
    assert first.get_header("X-goog-api-key") == second.get_header("X-goog-api-key") == "private-gemini-key"
    request, _ = read.call_args.args
    assert request.get_method() == "POST"
    assert request.full_url == f"{news.GEMINI_MODELS_URL}/{preferred}:generateContent"
    assert request.get_header("X-goog-api-key") == "private-gemini-key"
    assert request.get_header("Authorization") is None
    assert "private-gemini-key" not in request.data.decode()
    payload = json.loads(request.data)
    assert payload["systemInstruction"]["parts"] == [{"text": news.PROMPT}]
    user = payload["contents"][0]
    assert user["role"] == "user"
    assert json.loads(user["parts"][0]["text"]) == {
        "title": model_articles[0].title, "snippet": model_articles[0].snippet,
    }
    assert payload["generationConfig"] == {"responseMimeType": "application/json", "maxOutputTokens": 400}
    assert [(draft.title, draft.summary) for draft in drafts] == [(TITLE, SUMMARY)]
    assert warnings == []


def gemini_model_entry(name, methods=("generateContent",)):
    return {"name": f"models/{name}", "supportedGenerationMethods": list(methods)}


def test_gemini_ranks_newer_stable_flash_lite_models_first():
    available = {
        "gemini-3.10-flash-lite", "gemini-3.9-flash-lite", "gemini-4.0-flash",
        "gemini-4.0-flash-lite-preview", "gemini-4.0-flash-lite-image",
        "gemini-4.0-flash-tts", "gemini-4.0-flash-live", "gemini-4.0-flash-audio",
    }
    assert news.gemini_model_order(["gemini-2.5-flash-lite"], available) == [
        "gemini-3.10-flash-lite", "gemini-3.9-flash-lite", "gemini-4.0-flash",
    ]


@pytest.mark.parametrize("catalog_fails", [False, True])
def test_gemini_404_tries_next_model_for_same_article(monkeypatch, settings, day, model_articles, catalog_fails):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    first, second, *_ = settings.news["gemini_models"]
    text = json.dumps(dict(title=TITLE, summary=SUMMARY))
    response = json.dumps({"candidates": [{"content": {"parts": [{"text": text}]}}]}).encode()
    catalog = (OSError("private catalog detail") if catalog_fails else
               json.dumps({"models": [gemini_model_entry(second), gemini_model_entry(first)]}).encode())
    read = Mock(side_effect=[catalog, HTTPError(news.GEMINI_MODELS_URL, 404, "Not found", None, None),
                             response, response])
    monkeypatch.setattr(news, "read", read)
    drafts, warnings = news.news_candidates(settings, day, set(), 2)
    listing, first_attempt, retry, next_article = [call.args[0] for call in read.call_args_list]
    assert listing.get_method() == "GET"
    assert first_attempt.full_url == f"{news.GEMINI_MODELS_URL}/{first}:generateContent"
    assert retry.full_url == next_article.full_url == f"{news.GEMINI_MODELS_URL}/{second}:generateContent"
    assert first_attempt.data == retry.data
    assert [draft.slug for draft in drafts] == [article.slug for article in model_articles[:2]]
    assert warnings == []


def test_gemini_catalog_rate_limit_skips_gemini_for_rest_of_run(monkeypatch, settings, day, model_articles):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    monkeypatch.setenv("GH_TOKEN", "private-model-token")
    text = json.dumps(dict(title=TITLE, summary=SUMMARY))
    github_response = json.dumps({"choices": [{"message": {"content": text}}]}).encode()
    catalog_error = HTTPError(news.GEMINI_MODELS_URL, 429, "Rate limit", None, None)
    read = Mock(side_effect=[catalog_error, github_response, github_response])
    monkeypatch.setattr(news, "read", read)
    drafts, warnings = news.news_candidates(settings, day, set(), 2)
    requests = [call.args[0] for call in read.call_args_list]
    assert [(request.get_method(), request.full_url) for request in requests] == [
        ("GET", f"{news.GEMINI_MODELS_URL}?pageSize=1000"),
        ("POST", news.MODELS_URL),
        ("POST", news.MODELS_URL),
    ]
    assert [draft.slug for draft in drafts] == [article.slug for article in model_articles[:2]]
    assert warnings == []


def test_no_compatible_gemini_model_falls_back_to_github(monkeypatch, settings, day, model_articles):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    monkeypatch.setenv("GH_TOKEN", "private-model-token")
    catalog = json.dumps({"models": [
        gemini_model_entry(settings.news["gemini_models"][0], ("countTokens",)),
        gemini_model_entry("gemini-4.0-flash-image"),
    ]}).encode()
    text = json.dumps(dict(title=TITLE, summary=SUMMARY))
    github_response = json.dumps({"choices": [{"message": {"content": text}}]}).encode()
    read = Mock(side_effect=[catalog, github_response])
    monkeypatch.setattr(news, "read", read)
    drafts, warnings = news.news_candidates(settings, day, set(), 1)
    listing, fallback = [call.args[0] for call in read.call_args_list]
    assert listing.get_method() == "GET"
    assert fallback.full_url == news.MODELS_URL
    assert fallback.get_header("X-goog-api-key") is None
    assert [draft.slug for draft in drafts] == [model_articles[0].slug]
    assert warnings == []


@pytest.mark.parametrize("status", [400, 429, pytest.param(None, id="truncated-response")])
def test_gemini_failure_falls_back_and_only_rate_limit_disables_provider(
        monkeypatch, settings, day, model_articles, status):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    monkeypatch.setenv("GH_TOKEN", "private-model-token")
    monkeypatch.setattr(news, "gemini_catalog", lambda _: {settings.news["gemini_models"][0]})
    error = (IncompleteRead(b"private detail", 100) if status is None
             else HTTPError(news.GEMINI_MODELS_URL, status, "private detail", None, None))
    text = json.dumps(dict(title=TITLE, summary=SUMMARY))
    github_response = json.dumps({"choices": [{"message": {"content": text}}]}).encode()
    gemini_response = json.dumps({"candidates": [{"content": {"parts": [{"text": text}]}}]}).encode()
    last_response = github_response if status == 429 else gemini_response
    read = Mock(side_effect=[error, github_response, last_response])
    monkeypatch.setattr(news, "read", read)
    drafts, warnings = news.news_candidates(settings, day, set(), 2)
    requests = [call.args[0] for call in read.call_args_list]
    assert requests[0].full_url.startswith(news.GEMINI_MODELS_URL)
    assert requests[1].full_url == news.MODELS_URL
    assert requests[1].get_header("X-goog-api-key") is None
    assert requests[1].get_header("Authorization") == "Bearer private-model-token"
    assert requests[2].full_url.startswith(news.MODELS_URL if status == 429 else news.GEMINI_MODELS_URL)
    assert [draft.slug for draft in drafts] == [article.slug for article in model_articles[:2]]
    assert warnings == []


def test_provider_failures_warn_without_leaking_credentials(monkeypatch, settings, day, model_articles, capsys):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    monkeypatch.setenv("GH_TOKEN", "private-model-token")
    first, second, *_ = settings.news["gemini_models"]
    monkeypatch.setattr(news, "gemini_catalog", lambda _: {first, second})
    read = Mock(side_effect=[
        HTTPError(news.GEMINI_MODELS_URL, 404, "private-gemini-key", None, None),
        HTTPError(news.GEMINI_MODELS_URL, 429, "private-gemini-key", None, None),
        b"private-model-token",
        HTTPError(news.MODELS_URL, 429, "private-model-token", None, None),
    ])
    monkeypatch.setattr(news, "read", read)
    seen = set()
    drafts, warnings = news.news_candidates(settings, day, seen, 2)
    assert read.call_count == 4
    assert drafts == []
    assert seen == set()
    assert len(warnings) == 1
    for output in (warnings[0], capsys.readouterr().err):
        assert f"Gemini HTTP 404 en {first}; Gemini HTTP 429 en {second}" in output
        assert "GitHub Models HTTP 429; GitHub Models JSONDecodeError" in output
        assert "private-gemini-key" not in output
        assert "private-model-token" not in output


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
    assert warnings == ["No se generó el resumen de una noticia (GitHub Models HTTP 400)."]
    assert capsys.readouterr().err == warnings[0] + "\n"


@pytest.mark.parametrize(("failed_calls", "reasons"), [
    ([HTTPError(news.MODELS_URL, 429, "Rate limit", None, None)], "GitHub Models HTTP 429"),
    ([ValueError(), OSError(), ValueError()], "GitHub Models OSError; GitHub Models ValueError"),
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
    assert warnings == ["No se generaron los resúmenes de 4 noticias (GitHub Models ValueError)."]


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
