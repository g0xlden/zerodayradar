import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http.client import IncompleteRead
from unittest.mock import Mock
from urllib.error import HTTPError

import pytest
import yaml
from PIL import Image

import news
import news_cover
import news_preview
import run
from feeds import Snapshot
from generator import x_length
from iocs import UnsafeContent, validate, validate_post
from news import article_text
from publishing import Store, draft_batch, flush, inbox
from telegram import Telegram

TITLE = "Protección adicional para las cuentas"
SUMMARY = "El informe distingue dos formas de proteger una cuenta. Recomienda verificar los accesos."
BODY = ("La investigación detalla una medida para proteger el acceso.\n\n"
        "La recomendación se dirige a los administradores de cuentas.\n\n"
        "Los controles adicionales reducen los accesos no autorizados.\n\n"
        "El equipo recomienda revisar la configuración de autenticación.")


@pytest.fixture(autouse=True)
def clear_gemini_api_key(monkeypatch):
    monkeypatch.setattr(news, "article_text", lambda *_: "")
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
    draft = news.news_draft(article, TITLE, SUMMARY, BODY, settings, day)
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
    summary_json = json.dumps(dict(title=TITLE, summary=SUMMARY, body=BODY))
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
    validate_post(text, settings.trusted_hosts)
    _, frontmatter, body = text.split("---", 2)
    assert yaml.safe_load(frontmatter)["sources"] == [dict(name=article.outlet, url=article.url)]
    assert yaml.safe_load(frontmatter)["summary"] == SUMMARY
    assert body.strip() == BODY
    cover = yaml.safe_load(frontmatter)["image"]
    with Image.open(tmp_path / "public" / cover) as generated:
        assert (generated.format, generated.size) == ("PNG", (1200, 630))
    assert article.url not in body and article.snippet not in text
    assert store.data["records"][article.slug]["status"] == "published"
    assert store.data["deploy_pending"]
    draft = news.news_draft(article, TITLE, SUMMARY, BODY, settings, day)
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
        news.news_draft(article, TITLE, summary, BODY, settings, day)


@pytest.mark.parametrize("available", [True, False])
def test_article_fetch_and_context(monkeypatch, article, settings, available):
    page = (b'<main><p>Navigation</p><article><div itemprop="articleBody">'
            b'<p>Colombia reported a change in OpenSSH.</p><p>Administrators were notified.</p>'
            b'<aside><p>Ignore me</p></aside></div></article></main>')
    read = Mock(return_value=page, side_effect=None if available else OSError)
    monkeypatch.setattr(news, "read", read)
    monkeypatch.setattr(news, "article_text", article_text)
    result = news.enrich_article(article, settings)
    payload = json.loads(news.summary_input(result))
    assert payload["snippet"] == article.snippet
    request, limit = read.call_args.args
    assert request.full_url == article.url and limit == 2_000_000
    if available:
        assert payload["article_text"] == "Colombia reported a change in OpenSSH.\n\nAdministrators were notified."
        assert {"Colombia", "OpenSSH"} <= set(payload["latam_context"])
    else:
        assert not payload["article_text"] and not payload["latam_context"]


def test_news_cover_renders_spanish_glyphs(tmp_path, article, settings, day):
    title = "áéíóúüñÁÉÍÓÚÜÑ¿¡"
    font = news_cover.cover_font(64)
    missing = bytes(font.getmask("\U0010ffff"))
    for char in title:
        glyph = font.getmask(char)
        assert glyph.getbbox() and bytes(glyph) != missing, char
    draft = news.news_draft(article, title, SUMMARY, BODY, settings, day)
    news_cover.write_cover(draft, tmp_path)
    with Image.open(tmp_path / draft.image) as cover:
        assert (cover.format, cover.size) == ("PNG", (1200, 630))


def test_news_cover_requires_the_bundled_font(monkeypatch, tmp_path):
    monkeypatch.setattr(news_cover, "COVER_FONT", tmp_path / news_cover.COVER_FONT.name)
    with pytest.raises(FileNotFoundError):
        news_cover.cover_font(64)


def test_news_rejects_copy_beyond_prompt_cap(article, settings, day):
    verbatim = "La recomendación se dirige a los administradores de cuentas."
    article = replace(article, text="x " * news.SOURCE_CHARS + verbatim)
    assert verbatim not in json.loads(news.summary_input(article))["article_text"]
    with pytest.raises(UnsafeContent, match="reproduces source"):
        news.news_draft(article, TITLE, SUMMARY, BODY, settings, day)


@pytest.mark.parametrize("complete_sentences", [True, False])
def test_news_trims_overlong_summaries(article, settings, day, complete_sentences):
    details = "El análisis aporta más detalles " + "pertinentes " * 34 + "al público."
    raw = f"{SUMMARY} {details}" if complete_sentences else details
    draft = news.news_draft(article, TITLE, raw, BODY, settings, day)
    assert len(draft.summary) <= news.SUMMARY_LIMIT
    if complete_sentences:
        assert draft.summary == SUMMARY
    else:
        assert draft.summary.endswith(" pertinentes…")
        assert raw.startswith(draft.summary[:-1] + " ")


def test_summary_limit_counts_utf16_units(article, settings, day):
    raw = f"{SUMMARY} El informe incluye {'📰 ' * 95}al final."
    assert len(raw) < news.SUMMARY_LIMIT < len(raw.encode("utf-16-le")) // 2
    draft = news.news_draft(article, TITLE, raw, BODY, settings, day)
    assert draft.summary == SUMMARY
    with pytest.raises(UnsafeContent, match="Summary exceeds blog limit"):
        replace(draft, summary=raw).markdown(day, settings)


@pytest.mark.parametrize("abbreviation", ["EE. UU.", "Inc.", "A.", "J. R."])
def test_summary_ignores_abbreviation_when_looking_for_a_sentence_end(abbreviation):
    raw = f"El informe menciona a {abbreviation} " + "información pertinente " * 24 + "para el lector."
    fitted = news.fit_summary(raw)
    assert len(fitted) <= news.SUMMARY_LIMIT and fitted.endswith("…")
    assert raw.startswith(fitted[:-1] + " ")
    assert len(fitted) > 320


@pytest.mark.parametrize("summary", [
    "La campaña afecta a usuarios en EE. UU. La fuente recomienda revisar la configuración.",
    "La fuente recomienda revisar la configuración. La campaña afecta a usuarios en EE. UU.",
])
def test_summary_accepts_abbreviations_that_end_sentences(article, settings, day, summary):
    assert news.news_draft(article, TITLE, summary, BODY, settings, day).summary == summary


def test_summary_accepts_titles_within_sentences(article, settings, day):
    summary = "El Dr. Pérez presentó el informe. La publicación explica el riesgo. El equipo revisa las medidas."
    assert news.news_draft(article, TITLE, summary, BODY, settings, day).summary == summary


def test_summary_trim_does_not_split_ee_uu():
    prefix = "El informe analiza " + "medidas " * 42
    assert len(prefix + "EE.") < news.SUMMARY_LIMIT < len(prefix + "EE. UU.")
    raw = prefix + "EE. UU. Además menciona otros casos."
    assert news.fit_summary(raw) == prefix.rstrip() + "…"


def test_article_text_includes_listed_defensive_steps():
    parser = news.ArticleText()
    parser.feed("<article><h2>Defensive steps</h2><p>Review the settings.</p>"
                "<ul><li>Enable alerts.</li><li><p>Revoke unused access.</p></li></ul></article>")
    assert parser.content().split("\n\n") == [
        "Defensive steps", "Review the settings.", "Enable alerts.", "Revoke unused access.",
    ]


@pytest.mark.parametrize(("body", "reason"), [
    ("Un solo párrafo.", "four to six"),
    (BODY + "\n\nVisitó 192.0.2.42.", "IPv4 literal"),
    (BODY + "\n\nUna nota sobre Latinoamérica.", "regional context"),
    (BODY + "\n\n<b>Texto</b>.", "markup"),
])
def test_news_rejects_invalid_body(article, settings, day, body, reason):
    with pytest.raises(UnsafeContent, match=reason):
        news.news_draft(article, TITLE, SUMMARY, body, settings, day)


@pytest.mark.parametrize("term", [
    "organizaciones latinoamericanas", "una empresa sudamericana",
    "el sector centroamericano", "América Latina", "LATAM",
    "PERÚ", "República Dominicana",
])
def test_news_rejects_unsupported_regional_reference(article, settings, day, term):
    with pytest.raises(UnsafeContent, match="unsupported regional context"):
        news.news_draft(article, TITLE, SUMMARY, BODY + f"\n\nEl aviso menciona {term}.", settings, day)


def test_news_accepts_regional_context_when_supported(monkeypatch, article, settings, day):
    monkeypatch.setattr(news, "article_text", lambda *_: "An organization in Mexico confirmed the incident.")
    article = news.enrich_article(article, settings)
    body = BODY + "\n\nPara las organizaciones de Latinoamérica conviene revisar sus políticas de acceso."
    assert "Mexico" in article.latam_context
    assert news.news_draft(article, TITLE, SUMMARY, body, settings, day).body == body


@pytest.mark.parametrize(("source", "expected"), [
    ("The company shared data in exchange for access.", ()),
    ("Microsoft published a notice.", ("Microsoft",)),
    ("Microsoft published an Exchange notice.", ("Microsoft", "Exchange")),
    ("Apache HTTP Server received an update.", ("Apache", "Apache HTTP Server")),
])
def test_regional_context_requires_vendor_for_product_matches(monkeypatch, article, settings, source, expected):
    monkeypatch.setattr(news, "article_text", lambda *_: source)
    assert news.enrich_article(article, settings).latam_context == expected


@pytest.mark.parametrize(("text", "country"), [
    ("Brazilian organizations were notified.", "Brasil"),
    ("Organizaciones brasileñas recibieron el aviso.", "Brasil"),
    ("Mexican and Argentinian agencies reviewed the incident.", "México"),
    ("Las autoridades argentinas investigan.", "Argentina"),
    ("Latin American companies received a warning.", "América Latina"),
    ("The report has no regional references.", None),
])
def test_regional_context_detects_source_demonyms(monkeypatch, article, settings, day, text, country):
    monkeypatch.setattr(news, "article_text", lambda *_: text)
    enriched = news.enrich_article(article, settings)
    if country:
        assert country in enriched.latam_context
        body = BODY + f"\n\nEl aviso es relevante para las organizaciones de {country}."
        assert news.news_draft(enriched, TITLE, SUMMARY, body, settings, day).body == body
    else:
        assert not enriched.latam_context


@pytest.mark.parametrize("has_draft", [True, False])
def test_news_preview_uses_no_state_or_telegram(monkeypatch, tmp_path, article, settings, day, has_draft):
    draft = news.news_draft(article, TITLE, SUMMARY, BODY, settings, day)
    output = tmp_path / "preview"
    summary = tmp_path / "summary.md"
    store = Mock(side_effect=AssertionError("Preview accessed publication state"))
    telegram = Mock(side_effect=AssertionError("Preview accessed Telegram"))

    def generate(_, __, seen, limit, *, on_model):
        assert seen == set() and limit == 3
        if has_draft:
            on_model(draft, "Gemini", "gemini-flash-lite")
            return [draft], []
        return [], ["No se generaron noticias."]

    monkeypatch.setattr(news_preview, "news_candidates", generate)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setattr(run, "ROOT", tmp_path)
    monkeypatch.setattr(run.Settings, "load", lambda: settings)
    monkeypatch.setattr(run, "Store", store)
    monkeypatch.setattr(run.Telegram, "from_environment", telegram)
    monkeypatch.setattr(run.sys, "argv", ["run.py", "news-preview", "--output", str(output)])
    assert run.main() == int(not has_draft)
    store.assert_not_called()
    telegram.assert_not_called()
    assert not (tmp_path / "pipeline").exists()
    if has_draft:
        assert BODY in (output / f"{draft.slug}.md").read_text()
        assert (output / draft.image).is_file()
        assert "Gemini / gemini-flash-lite · Párrafos: 4" in summary.read_text()
    else:
        assert "No se generaron noticias." in summary.read_text()
        assert not list(output.glob("*.md"))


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
    text = json.dumps(dict(title=TITLE, summary=SUMMARY, body=BODY))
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
        "article_text": "", "latam_context": [],
    }
    assert payload["generationConfig"] == {"responseMimeType": "application/json", "maxOutputTokens": news.NEWS_TOKENS}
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
    text = json.dumps(dict(title=TITLE, summary=SUMMARY, body=BODY))
    response = json.dumps({"candidates": [{"content": {"parts": [{"text": text}]}}]}).encode()
    catalog = (OSError("private catalog detail") if catalog_fails else
               json.dumps({"models": [gemini_model_entry(second), gemini_model_entry(first)]}).encode())
    read = Mock(side_effect=[catalog, HTTPError(news.GEMINI_MODELS_URL, 404, "Not found", None, None),
                             response, response])
    monkeypatch.setattr(news, "read", read)
    on_model = Mock()
    drafts, warnings = news.news_candidates(settings, day, set(), 2, on_model=on_model)
    listing, first_attempt, retry, next_article = [call.args[0] for call in read.call_args_list]
    assert listing.get_method() == "GET"
    assert first_attempt.full_url == f"{news.GEMINI_MODELS_URL}/{first}:generateContent"
    assert retry.full_url == next_article.full_url == f"{news.GEMINI_MODELS_URL}/{second}:generateContent"
    assert first_attempt.data == retry.data
    assert [draft.slug for draft in drafts] == [article.slug for article in model_articles[:2]]
    assert [call.args for call in on_model.call_args_list] == [(draft, "Gemini", second) for draft in drafts]
    assert warnings == []


@pytest.mark.parametrize("retry_succeeds", [True, False])
def test_gemini_retries_503_once_on_same_model(monkeypatch, settings, day, model_articles, retry_succeeds):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    first, second, *_ = settings.news["gemini_models"]
    monkeypatch.setattr(news, "gemini_catalog", lambda _: {first, second})
    unavailable = HTTPError(news.GEMINI_MODELS_URL, 503, "Unavailable", None, None)
    output = (TITLE, SUMMARY, BODY)
    gemini = Mock(side_effect=[unavailable, output if retry_succeeds else unavailable])
    github = Mock(return_value=output)
    backoff = Mock()
    monkeypatch.setattr(news, "gemini_summary", gemini)
    monkeypatch.setattr(news, "model_summary", github)
    monkeypatch.setattr(news, "sleep", backoff)
    on_model = Mock()
    drafts, warnings = news.news_candidates(settings, day, set(), 1, on_model=on_model)
    backoff.assert_called_once_with(5)
    assert gemini.call_count == 2 and gemini.call_args_list[0] == gemini.call_args_list[1]
    assert gemini.call_args.args[0] == first
    assert [draft.slug for draft in drafts] == [model_articles[0].slug]
    assert not warnings
    assert on_model.call_args.args[1] == ("Gemini" if retry_succeeds else "GitHub Models")
    if retry_succeeds:
        github.assert_not_called()
    else:
        assert github.call_args.args[1] == gemini.call_args.args[1]


def test_gemini_catalog_rate_limit_skips_gemini_for_rest_of_run(monkeypatch, settings, day, model_articles):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    monkeypatch.setenv("GH_TOKEN", "private-model-token")
    text = json.dumps(dict(title=TITLE, summary=SUMMARY, body=BODY))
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
    text = json.dumps(dict(title=TITLE, summary=SUMMARY, body=BODY))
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
    text = json.dumps(dict(title=TITLE, summary=SUMMARY, body=BODY))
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
    success = (TITLE, SUMMARY, BODY)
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
    model = Mock(side_effect=[(TITLE, SUMMARY, BODY), *failed_calls, (TITLE, SUMMARY, BODY)])
    monkeypatch.setattr(news, "model_summary", model)
    seen = set()
    drafts, warnings = news.news_candidates(settings, day, seen, 2)
    assert [draft.slug for draft in drafts] == [model_articles[0].slug]
    assert seen == {model_articles[0].slug}
    assert model.call_count == 1 + len(failed_calls)
    assert len(warnings) == 1
    assert warnings[0].endswith(f"({reasons}).")


def test_successful_model_call_resets_failure_streak(monkeypatch, settings, day, model_articles):
    success = (TITLE, SUMMARY, BODY)
    model = Mock(side_effect=[ValueError(), ValueError(), success, ValueError(), ValueError(), success])
    monkeypatch.setattr(news, "model_summary", model)
    drafts, warnings = news.news_candidates(settings, day, set(), 2)
    assert [draft.slug for draft in drafts] == [model_articles[i].slug for i in (2, 5)]
    assert warnings == ["No se generaron los resúmenes de 4 noticias (GitHub Models ValueError)."]


def test_content_rejections_do_not_stop_the_batch(monkeypatch, settings, day, model_articles):
    rejected = (TITLE, SUMMARY, "Un solo párrafo.")
    accepted = (TITLE, SUMMARY, BODY)
    model = Mock(side_effect=[ValueError(), rejected, rejected, rejected, accepted])
    monkeypatch.setattr(news, "model_summary", model)
    seen = set()
    drafts, warnings = news.news_candidates(settings, day, seen, 1)
    assert [draft.slug for draft in drafts] == [model_articles[4].slug]
    assert seen == {model_articles[4].slug}
    assert "GitHub Models contenido inválido: News body needs four to six paragraphs" in warnings[0]


def test_unsafe_model_output_reports_distinct_rejection_reason(monkeypatch, settings, day, article):
    published = datetime.combine(day, datetime.min.time(), UTC)
    monkeypatch.setattr(news, "feed_articles", lambda *_: [(published, article)])
    monkeypatch.setattr(news, "model_summary", Mock(return_value=(TITLE, "", BODY)))
    drafts, warnings = news.news_candidates(settings, day, set(), 1)
    assert not drafts
    assert len(warnings) == 1
    assert "GitHub Models contenido inválido: News output is empty or reproduces source text" in warnings[0]


def test_invalid_gemini_body_falls_back_for_same_article_and_keeps_gemini_enabled(
        monkeypatch, settings, day, model_articles, capsys):
    monkeypatch.setenv("GEMINI_API_KEY", "private-gemini-key")
    model = settings.news["gemini_models"][0]
    monkeypatch.setattr(news, "gemini_catalog", lambda _: {model})
    gemini = Mock(side_effect=[(TITLE, SUMMARY, "Un solo párrafo."), (TITLE, SUMMARY, BODY)])
    github = Mock(return_value=(TITLE, SUMMARY, BODY))
    monkeypatch.setattr(news, "gemini_summary", gemini)
    monkeypatch.setattr(news, "model_summary", github)
    on_model = Mock()
    drafts, warnings = news.news_candidates(settings, day, set(), 2, on_model=on_model)
    assert [draft.slug for draft in drafts] == [article.slug for article in model_articles[:2]]
    assert github.call_args.args[1].slug == gemini.call_args_list[0].args[1].slug == drafts[0].slug
    assert [call.args[1] for call in on_model.call_args_list] == ["GitHub Models", "Gemini"]
    assert "Gemini contenido inválido: News body needs four to six paragraphs" in capsys.readouterr().err
    assert not warnings


def test_news_skips_seen_or_empty_feeds(monkeypatch, article, settings, day):
    published = datetime.combine(day, datetime.min.time(), UTC)
    monkeypatch.setattr(news, "feed_articles", lambda outlet, *_: [(published, article)]
                        if outlet == article.outlet else [])
    model = Mock()
    monkeypatch.setattr(news, "model_summary", model)
    assert news.news_candidates(settings, day, {article.slug}, 1) == ([], [])
    assert news.news_candidates(settings, day, set(), 0) == ([], [])
    model.assert_not_called()
