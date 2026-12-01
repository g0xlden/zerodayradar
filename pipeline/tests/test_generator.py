from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from feeds import Snapshot
from generator import ACTION, alert, candidates, severity, x_length, x_template
from iocs import UnsafeContent, validate


def test_alert_contract_and_intent(cve, settings, day):
    draft = alert(cve, ["Cisco"], "Cisco Example", settings, day)
    metadata, body = draft.markdown(day, settings).split("---", 2)[1:]
    assert yaml.safe_load(metadata) == dict(
        title="Alerta | Cisco Example: CVE-2025-12345",
        date=str(day), format="alerta", summary=draft.summary, cves=[cve["id"]],
        vendors=["Cisco"], severity="critica", kev=False, sources=draft.sources,
    )
    assert f"> {cve['description']}" in body
    assert "http://" not in body and "https://" not in body
    assert body.strip().endswith(ACTION)
    intent = urlsplit(draft.intent(settings))
    assert (intent.netloc, intent.path) == ("x.com", "/intent/post")
    copy = parse_qs(intent.query)["text"][0]
    assert copy.startswith("ALERTA | Cisco Example:")
    assert copy.endswith("#Cisco #CVE #ciberseguridad")
    assert settings.post_url(draft.slug, "x") in copy
    assert "utm_source=x&utm_medium=social&utm_campaign=cve-2025-12345" in copy
    assert x_length(copy) <= 280


@pytest.mark.parametrize(("score", "label"), [
    (None, "baja"), (0, "baja"), (3.9, "baja"), (4, "media"), (7, "alta"), (9, "critica"),
])
def test_severity(score, label):
    assert severity(score) == label


def test_watchlist_and_priority(cve, settings, day):
    rows = [
        cve,
        dict(cve, id="CVE-2025-23456", cvss=6.0, kev=True),
        dict(cve, id="CVE-2025-34567", description="Unlisted Router contains a flaw.", kev=True),
        dict(cve, id="CVE-2025-45678", cvss=8.9),
        dict(cve, id="CVE-2025-56789", published="2024-01-01"),
        dict(cve, id="CVE-2025-67890", description="Unlisted application on Windows has a flaw."),
    ]
    drafts, warnings = candidates(Snapshot(cves=rows), settings, day, {})
    assert [draft.slug for draft in drafts] == ["cve-2025-23456", "cve-2025-12345"]
    assert warnings == []
    assert candidates(Snapshot(), settings, day, {}) == ([], [])


@pytest.mark.parametrize(("description", "warning"), [
    (None, "No se encontró"),
    ("Unlisted Router contains a flaw.", "no coincide con la lista de vigilancia"),
    ("Cisco contains a vulnerability at bad.example.", "regla de contenido público seguro"),
])
def test_manual_cve_keeps_publication_guards(cve, settings, day, description, warning):
    rows = [dict(cve, description=description)] if description else []
    drafts, warnings = candidates(Snapshot(cves=rows), settings, day, {}, cve=cve["id"])
    assert drafts == []
    assert len(warnings) == 1 and warning in warnings[0]


def test_radar_uses_top_ten_weekly_and_aggregate_counts(cve, settings, day):
    sunday = day.replace(day=9)
    rows = [dict(cve, id=f"CVE-2025-{10000 + index}", cvss=float(index) / 2,
                 kev=index == 11) for index in range(12)]
    snapshot = Snapshot(cves=rows, kev={cve["id"]: {"dateAdded": "2025-03-07"}},
                        counts={"OpenPhish": 120})
    drafts, warnings = candidates(snapshot, settings, sunday, {"OpenPhish": 115})
    assert not warnings
    radar = drafts[-1]
    assert radar.slug == "radar-2025-s10"
    assert len(radar.cves) == 10
    assert radar.cves[0] == "CVE-2025-10011"
    assert "CVE-2025-10011, Cisco (CVSS 5.5) · en CISA KEV" in radar.body
    assert "OpenPhish: 120 registros (variación: +5)" in radar.body
    assert "1 CVEs nuevas en CISA KEV." in radar.x_text
    assert "Métricas" not in radar.markdown(sunday, settings)
    empty, _ = candidates(Snapshot(), settings, sunday, {})
    assert "No hay CVEs disponibles" in empty[0].body


@pytest.mark.parametrize("value", [
    "192.0.2.33", "2001:db8::a", "suspicious.example", "https://example.test/report",
    "https://www.cisa.gov.example.test/", "https://nvd.nist.gov/?next=example%2Etest",
    "http://nvd.nist.gov/vuln/detail/CVE-2025-12345", "//example.test/p",
    "evil-site.com", "sub.example.org", "EVIL-SITE.COM", "asp.net", "sub.ASP.NET",
    "ASP.NET/path", "https://ASP.NET/", "https://nvd.nist.gov/?next=ASP.NET",
    "ASP.NET:443", "user@ASP.NET", "ASP[.]NET", "ASP(.)NET", "evil-site[.]com",
    "evil-site(.)com", "hxxps://evil-site[.]com", "hxxps[:]//evil-site[.]com",
    "https%253A%252F%252Fexample.org", "evil\u200bsite.com", "evil\uff0ecom",
    "a" * 32, "a" * 40, "a" * 64, "a" * 128,
])
def test_generator_rejects_raw_iocs(cve, settings, day, value):
    cve["description"] += f" The description mentions {value}."
    with pytest.raises(UnsafeContent):
        alert(cve, ["Cisco"], "Cisco Example", settings, day)
    assert candidates(Snapshot(cves=[cve]), settings, day, {})[0] == []


@pytest.mark.parametrize("product", ["ASP.NET", "ASP.NET Core", "Node.js", "Vue.js"])
def test_alert_keeps_recognized_product_names(cve, settings, day, product):
    cve["description"] = f"Microsoft reported a vulnerability in {product}."
    drafts, warnings = candidates(Snapshot(cves=[cve]), settings, day, {})
    assert not warnings
    assert f"> Microsoft reported a vulnerability in {product}." in drafts[0].markdown(day, settings)


def test_guard_allows_real_attribution_and_versions(settings):
    validate(
        "Versión 1.2.3. https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
        settings.trusted_hosts,
    )


def test_alert_does_not_quote_a_method(cve, settings, day):
    cve["description"] = "Cisco Example permits unauthorized access by using a crafted request."
    with pytest.raises(UnsafeContent):
        alert(cve, ["Cisco"], "Cisco Example", settings, day)


def test_verified_remediation_must_have_safe_advisory(cve, settings, day):
    settings.allowed_hosts.add("www.cisco.com")
    reviewed = {"action": "Actualicen a la versión 2.5", "url": "https://www.cisco.com/advisory"}
    settings.remediations[cve["id"]] = reviewed
    draft = alert(cve, ["Cisco"], "Cisco Example", settings, day)
    assert "Qué hacer: Actualicen a la versión 2.5." in draft.x_text
    assert {"name": "Aviso del fabricante", "url": reviewed["url"]} in draft.sources
    reviewed["url"] = "https://ioc.example/test"
    with pytest.raises(UnsafeContent):
        alert(cve, ["Cisco"], "Cisco Example", settings, day)


def test_x_trim_and_weight(settings):
    long = "Cisco " + "Long" * 90
    url = settings.post_url("cve-2025-12345", "x")
    assert x_length(url + " ñ📌") == 27
    result = x_template(
        f"ALERTA | {long}: CVE-2025-12345 (CVSS 9.8)", "Contexto " * 40,
        [(long, "Cisco")], "Qué hacer: " + "x" * 178,
        url, ["#Cisco", "#CVE", "#ciberseguridad"],
    )
    assert "Contexto" not in result and long not in result
    assert result.endswith("#Cisco #CVE")
    assert "Qué hacer: " + "x" * 178 in result and url in result
    with pytest.raises(UnsafeContent):
        x_template("Radar", "", [], "Qué hacer: " + "x" * 280, url, ["#LATAM"])
