from datetime import date
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from feeds import Snapshot
from generator import ACTION, alert, candidates, describe, radar, radar_x_title, severity, x_length, x_template
from iocs import UnsafeContent, validate


def test_alert_contract_and_intent(cve, settings, day):
    draft = alert(cve, ["Cisco"], "Cisco Example", settings, day)
    metadata, body = draft.markdown(day, settings).split("---", 2)[1:]
    assert yaml.safe_load(metadata) == dict(
        title="Alerta | Cisco Example: CVE-2025-12345",
        date=f"{day}T00:00:00+00:00", format="alerta", summary=draft.summary, cves=[cve["id"]],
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


@pytest.mark.parametrize(("kev", "description", "context"), [
    (True, "Cisco Example contains an authentication bypass vulnerability.",
     "La falla permite eludir la autenticación. En CISA KEV: se explota."),
    (True, "Cisco Example contains a vulnerability, but not an authentication bypass.",
     "Revisen si usan una versión afectada. En CISA KEV: se explota."),
    (False, "Cisco Example contains a vulnerability in its web interface.",
     "Revisen si usan una versión afectada. Sin explotación conocida."),
    (None, "Cisco Example contains a vulnerability in its web interface.",
     "Revisen si usan una versión afectada. Estado en CISA KEV no disponible."),
])
def test_alert_x_context_uses_nvd_and_kev(cve, settings, day, kev, description, context):
    draft = alert(dict(cve, kev=kev, description=description), ["Cisco"], "Cisco Example", settings, day)
    assert draft.x_text.split("\n\n")[1] == context
    assert draft.x_text.split("\n\n")[2] == f"Qué hacer: {ACTION}"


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
        dict(cve, id="CVE-2025-45678", cvss=8.7),
        dict(cve, id="CVE-2025-56789", published="2024-01-01"),
        dict(cve, id="CVE-2025-67890", description="Unlisted application on Windows has a flaw."),
    ]
    drafts, warnings = candidates(Snapshot(cves=rows), settings, day, {})
    assert [draft.slug for draft in drafts] == ["cve-2025-23456", "cve-2025-34567", "cve-2025-12345"]
    assert warnings == []
    assert candidates(Snapshot(), settings, day, {}) == ([], [])


@pytest.mark.parametrize(("maker", "product", "vendor"), [
    ("Apache", "Tomcat", "Apache"),
    ("Apache", "HTTP Server", "Apache"),
    ("Apache", "Struts 2", "Apache"),
    ("Apache", "ActiveMQ", "Apache"),
    ("Apache", "Axis", "Apache"),
    ("Apache", "Roller", "Apache"),
    ("Palo Alto Networks", "PAN-OS", "Palo Alto Networks"),
    ("Palo Alto Networks", "GlobalProtect", "Palo Alto Networks"),
    ("Ivanti", "Connect Secure", "Ivanti"),
    ("Ivanti", "Endpoint Manager Mobile (EPMM)", "Ivanti"),
    ("Citrix", "NetScaler ADC and Gateway", "Citrix"),
    ("OpenSSL", "OpenSSL", "OpenSSL"),
    ("F5", "NGINX", "Nginx"),
    ("Atlassian", "Confluence Server", "Atlassian"),
    ("Atlassian", "Jira Server", "Atlassian"),
])
def test_approved_kev_products_generate_alerts(cve, settings, day, maker, product, vendor):
    snapshot = Snapshot(cves=[dict(cve, kev=True)], kev={
        cve["id"]: {"vendorProject": maker, "product": product},
    })
    drafts, warnings = candidates(snapshot, settings, day, {})
    assert not warnings
    draft, = drafts
    assert draft.vendors == [vendor]
    assert draft.title == f"Alerta | {product}: {cve['id']}"
    assert draft.x_text.endswith(f"#{vendor.replace(' ', '')} #CVE #ciberseguridad")


@pytest.mark.parametrize(("subject", "expected"), [
    ("Apache Tomcat", (["Apache"], "Tomcat")),
    ("Apache HTTP Server", (["Apache"], "Apache HTTP Server")),
    ("apache:http_server", (["Apache"], "Apache HTTP Server")),
    ("paloaltonetworks:pan-os", (["Palo Alto Networks"], "PAN-OS")),
    ("paloaltonetworks:pan_os", (["Palo Alto Networks"], "PAN-OS")),
    ("ivanti:connect_secure", (["Ivanti"], "Connect Secure")),
    ("citrix:netscaler_adc", (["Citrix"], "NetScaler")),
    ("OpenSSL", (["OpenSSL"], "OpenSSL")),
    ("f5:nginx", (["Nginx"], "Nginx")),
    ("Atlassian Confluence", (["Atlassian"], "Confluence")),
])
def test_approved_products_match_nvd_subjects(cve, settings, subject, expected):
    row = dict(cve, description=f"{subject} contains a vulnerability.")
    assert describe(row, Snapshot(), settings) == expected


@pytest.mark.parametrize(("maker", "product"), [
    ("Apache", "Superset"),
    ("Apache", ""),
    ("Acme", "HTTP Server"),
    ("Acme", "Axis"),
    ("F5", "BIG-IP"),
    ("Atlassian", "Bitbucket Server"),
])
def test_unlisted_products_do_not_match_a_vendor_key(cve, settings, day, maker, product):
    row = dict(cve, description=f"{maker} {product} contains a vulnerability.")
    kev = {cve["id"]: {"vendorProject": maker, "product": product}}
    assert candidates(Snapshot(cves=[row], kev=kev), settings, day, {}) == ([], [])
    assert candidates(Snapshot(cves=[row]), settings, day, {}) == ([], [])


@pytest.mark.parametrize(("description", "product", "expected"), [
    ("In the Linux kernel, an issue was found.", None, ["Linux Kernel"]),
    ("Linux contains an issue.", None, []),
    ("OpenSSH contains an issue.", None, ["OpenSSH"]),
    ("Sudo before 1.9.17p1 contains an issue.", None, ["sudo"]),
    ("An error in a sudo command causes an issue.", None, []),
    ("Sudo command usage causes an issue.", None, []),
    ("An issue was found.", "sudo", ["sudo"]),
    ("An issue was found.", "Backup tool with sudo", []),
])
def test_linux_watchlist_products(cve, settings, description, product, expected):
    kev = {cve["id"]: {"vendorProject": "Example", "product": product}} if product else None
    assert describe(dict(cve, description=description), Snapshot(kev=kev), settings)[0] == expected


@pytest.mark.parametrize(("kev", "cvss", "product", "eligible"), [
    (True, None, "Unlisted", True),
    (True, 2.0, "Unlisted", True),
    (False, 8.8, "OpenSSH", True),
    (False, 8.7, "OpenSSH", False),
    (False, 9.8, "Unlisted", False),
])
def test_alert_eligibility(cve, settings, day, kev, cvss, product, eligible):
    row = dict(cve, kev=kev, cvss=cvss, description=f"{product} contains an issue.")
    drafts, warnings = candidates(Snapshot(cves=[row]), settings, day, {})
    assert len(drafts) == eligible
    assert not warnings
    if eligible:
        assert drafts[0].kev is kev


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
    assert radar.x_text.startswith("Radar semanal | 2 al 8 de marzo de 2025\n\n")
    assert "1 CVEs nuevas en CISA KEV. Prioridad LATAM:\n- CVE-2025-10011, Cisco (5.5)" in radar.x_text
    assert "Métricas" not in radar.markdown(sunday, settings)
    empty, _ = candidates(Snapshot(), settings, sunday, {})
    assert "No hay CVEs disponibles" in empty[0].body
    assert "Altas de la semana en CISA KEV: sin datos." in empty[0].x_text
    assert "Prioridad LATAM:" not in empty[0].x_text


@pytest.mark.parametrize(("start", "end", "expected"), [
    (date(2025, 3, 30), date(2025, 4, 5), "30 de marzo al 5 de abril de 2025"),
    (date(2024, 12, 29), date(2025, 1, 4), "29 de diciembre de 2024 al 4 de enero de 2025"),
])
def test_radar_x_date_ranges(start, end, expected):
    assert radar_x_title(start, end) == f"Radar semanal | {expected}"


def test_radar_x_trim_keeps_kev_and_both_highlights(cve, settings):
    cves = [
        dict(cve, published="2025-03-07", kev=True),
        dict(cve, id="CVE-2025-23456", published="2025-03-07", cvss=9.0, kev=True),
    ]
    kev = {
        cves[0]["id"]: dict(dateAdded="2025-03-07", vendorProject="Cisco",
                            product="Cisco " + "Router " * 25),
        cves[1]["id"]: dict(dateAdded="2025-03-07", vendorProject="Fortinet",
                            product="Fortinet " + "Firewall " * 25),
    }
    draft = radar(Snapshot(cves=cves, kev=kev), settings, date(2025, 3, 9), {})
    assert draft.x_text == (
        "Radar semanal | 2 al 8 de marzo de 2025\n\n"
        "2 CVEs nuevas en CISA KEV. Prioridad LATAM:\n"
        "- CVE-2025-12345, Cisco (9.8)\n"
        "- CVE-2025-23456, Fortinet (9.0)\n\n"
        "Top 10 y qué hacer:\n\n"
        f"{settings.post_url(draft.slug, 'x')}\n#ZeroDayRadar #LATAM"
    )
    assert x_length(draft.x_text) <= 280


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


@pytest.mark.parametrize(("kev", "status"), [
    (True, "En CISA KEV."),
    (False, "No figura en CISA KEV."),
])
def test_alert_x_keeps_long_reviewed_remediation_and_kev(cve, settings, day, kev, status):
    action = (
        "Actualicen el sistema a la versión corregida del fabricante y reinicien el servicio. "
        "Si no pueden aplicar el parche de inmediato, restrinjan la administración a la red de confianza."
    )
    if not kev:
        action = action.replace("de inmediato", "hoy")
    settings.allowed_hosts.add("www.cisco.com")
    settings.remediations[cve["id"]] = {"action": action, "url": "https://www.cisco.com/advisory"}

    draft = alert(dict(cve, kev=kev), ["Cisco"], "Cisco Example", settings, day)

    assert draft.x_text.startswith(f"ALERTA | Cisco: {cve['id']}")
    assert draft.x_text.split("\n\n")[1] == status
    assert f"Qué hacer: {action}" in draft.x_text
    assert settings.post_url(draft.slug, "x") in draft.x_text
    assert draft.x_text.endswith("#CVE")
    assert x_length(draft.x_text) <= 280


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
    assert result.endswith("#CVE #ciberseguridad")
    assert "Qué hacer: " + "x" * 178 in result and url in result
    with pytest.raises(UnsafeContent):
        x_template("Radar", "", [], "Qué hacer: " + "x" * 280, url, ["#LATAM"])


@pytest.mark.parametrize(("product", "tags"), [
    ("Cisco IOS XE", "#CVE #ciberseguridad"),
    ("IOS XE", "#Cisco #CVE #ciberseguridad"),
])
@pytest.mark.parametrize("kev", [
    "En CISA KEV: se explota.",
    "Sin explotación conocida.",
    "Estado en CISA KEV no disponible.",
])
def test_x_context_trim_only_removes_repeated_vendor_tag(settings, product, tags, kev):
    result = x_template(
        f"ALERTA | {product}: CVE-2025-12345 (CVSS 9.8)", "Contexto " * 40,
        [(product, "Cisco")], f"Qué hacer: {ACTION}",
        settings.post_url("cve-2025-12345", "x"), ["#Cisco", "#CVE", "#ciberseguridad"],
        kev=kev,
    )
    assert result.startswith(f"ALERTA | {product}:")
    assert result.split("\n\n")[1] == kev
    assert result.splitlines()[-1] == tags


def test_x_limit_counts_long_utm_links_as_23(settings):
    link = settings.post_url("cve-2025-12345", "x")
    action = "Qué hacer: " + "ñ" * 200
    remainder = 280 - x_length(x_template("Alerta", "", [], action, link, ["#CVE"]))
    action += "ñ" * remainder
    assert len(link) > 23
    assert x_length(link) == 23
    assert x_length(x_template("Alerta", "", [], action, link, ["#CVE"])) == 280
    with pytest.raises(UnsafeContent, match="exceeds 280"):
        x_template("Alerta", "", [], action + "ñ", link, ["#CVE"])
